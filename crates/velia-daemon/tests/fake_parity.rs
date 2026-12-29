//! The fake daemon of the test kit behaves as the real one. Each test
//! runs one script against the real daemon (with the fake Proton API, a
//! fake tunnel and the fake `velia-helper`) and against `FakeDaemon`, and
//! compares what a client sees after every step (`velia_testkit::parity`).
//! Every behaviour of the daemon that a page of the app uses has a script
//! here.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::fake_tunnel::{FakeTunnel, Knobs};
use common::*;
use velia_core::recents::TargetValue;
use velia_dbus::helper::HelperError;
use velia_dbus::{Daemon1Proxy, keys};
use velia_testkit::parity::{
    BoxFuture, FakeHelperMode, Observed, Rig, Step, proton_servers, run, target, value,
};
use velia_testkit::{
    EventLog, FakeApplied, FakeConfig, FakeDaemon, FakeHelper, FakeProton, PrivateBus, Scenario,
};
use zbus::proxy::CacheProperties;

/// The real daemon and its doubles.
struct RealRig {
    t: TestDaemon,
    tunnel: Arc<FakeTunnel>,
    helper: Arc<FakeHelper>,
    _proton: FakeProton,
}

impl Rig for RealRig {
    fn proxy(&self) -> &Daemon1Proxy<'static> {
        &self.t.proxy
    }

    fn helper(&self, mode: FakeHelperMode) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let (delay, failing) = match mode {
                FakeHelperMode::Ready => (Duration::ZERO, None),
                FakeHelperMode::Slow(delay) => (delay, None),
                FakeHelperMode::Refuse("failed") => (
                    Duration::ZERO,
                    Some(HelperError::Failed("the fake service refused".into())),
                ),
                FakeHelperMode::Refuse(_) => (
                    Duration::ZERO,
                    Some(HelperError::NotAuthorized("polkit said no".into())),
                ),
                FakeHelperMode::Missing => (
                    Duration::ZERO,
                    Some(HelperError::Unavailable("not installed".into())),
                ),
            };
            self.helper.set_delay(delay);
            self.helper.set_failing(failing);
        })
    }

    fn tunnel_lost(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move { self.tunnel.drop_tunnel() })
    }

    fn recovered(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.helper.set_state(FakeApplied::default());
            self.helper.announce_recovery();
        })
    }
}

/// The fake daemon on a private bus of its own.
struct FakeRig {
    fake: FakeDaemon,
    proxy: Daemon1Proxy<'static>,
    _bus: PrivateBus,
}

impl Rig for FakeRig {
    fn proxy(&self) -> &Daemon1Proxy<'static> {
        &self.proxy
    }

    fn helper(&self, mode: FakeHelperMode) -> BoxFuture<'_, ()> {
        Box::pin(async move { self.fake.set_helper(mode) })
    }

    fn tunnel_lost(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.fake.lose_tunnel().await.expect("lose the tunnel");
        })
    }

    fn recovered(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.fake.recover().await.expect("recover");
        })
    }
}

/// The real daemon with an account of `password`, serving the fake's
/// servers, without settings.toml.
async fn real(change: impl FnOnce(&mut FakeConfig)) -> RealRig {
    let mut config = FakeConfig {
        password: "good".into(),
        totp: None,
        servers: Vec::new(),
        extra_logicals: proton_servers(),
        ..FakeConfig::default()
    };
    change(&mut config);
    let proton = FakeProton::start(config).await;
    let helper = FakeHelper::new(EventLog::default());
    let tunnel = FakeTunnel::new(Knobs {
        log: Some(helper.log()),
        ..Knobs::default()
    });
    let t = TestDaemon::new(&proton)
        .tunnel(tunnel.clone())
        .helper(Arc::clone(&helper))
        .start()
        .await;
    RealRig {
        t,
        tunnel,
        helper,
        _proton: proton,
    }
}

async fn fake() -> FakeRig {
    let bus = PrivateBus::start().expect("private bus");
    let service = bus.connect().await.expect("fake daemon connection");
    let fake = FakeDaemon::serve(&service, Scenario::LoggedOut)
        .await
        .expect("serve the fake daemon");
    let client = bus.connect().await.expect("client connection");
    let proxy = Daemon1Proxy::builder(&client)
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .expect("Daemon1 proxy");
    FakeRig {
        fake,
        proxy,
        _bus: bus,
    }
}

/// Runs `script` on both daemons and compares them step by step; what
/// both showed, for the checks that the script did what it means.
async fn same(script: &[Step], change: impl FnOnce(&mut FakeConfig)) -> Vec<Observed> {
    let real = real(change).await;
    let fake = fake().await;
    let real = run(&real, script).await;
    let fake = run(&fake, script).await;
    for (i, step) in script.iter().enumerate() {
        assert_eq!(
            real[i], fake[i],
            "step {i}, {step:?}: the real daemon (left) and the fake (right) differ"
        );
    }
    real
}

fn key(map: &std::collections::BTreeMap<String, String>, key: &str) -> String {
    map.get(key).cloned().unwrap_or_default()
}

fn text(value: &str) -> TargetValue {
    TargetValue::Text(value.to_string())
}

fn flag(value: bool) -> TargetValue {
    TargetValue::Flag(value)
}

fn kill_switch(mode: &'static str) -> Step {
    Step::SetSettings(vec![(keys::KILL_SWITCH, value(mode))])
}

fn fastest() -> Step {
    Step::Connect(target(&[]))
}

fn country(code: &str) -> Step {
    Step::Connect(target(&[(keys::COUNTRY, text(code))]))
}

fn default() -> Step {
    Step::Connect(target(&[(keys::DEFAULT, flag(true))]))
}

fn default_connection(pairs: &[(&str, TargetValue)]) -> Step {
    let dict: std::collections::HashMap<String, zbus::Variant<'static>> = pairs
        .iter()
        .map(|(key, value)| {
            let value = match value {
                TargetValue::Text(text) => zbus::Variant::from(text.clone()),
                TargetValue::Flag(flag) => zbus::Variant::from(*flag),
            };
            ((*key).to_string(), value)
        })
        .collect();
    Step::SetSettings(vec![(keys::DEFAULT_CONNECTION, value(dict))])
}

fn ready(observed: &[Observed]) {
    // A script that never reached its point compares nothing useful.
    assert!(
        observed.iter().all(|o| !o.session_state.is_empty()),
        "{observed:#?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn standard_kill_switch_connect_disconnect() {
    let o = same(
        &[
            Step::Login("good"),
            kill_switch("standard"),
            fastest(),
            Step::Disconnect,
            country("CH"),
            Step::Logout,
        ],
        |_| {},
    )
    .await;
    assert_eq!(o[2].connection_state, "connected");
    assert!(o[2].kill_switch_active, "standard, connected");
    assert_eq!(
        key(&o[2].protection_applied, keys::KILL_SWITCH),
        "\"standard\""
    );
    assert!(!o[3].kill_switch_active, "standard, after Disconnect");
    assert_eq!(o[4].server, "CH#1");
    assert_eq!(o[5].session_state, "logged-out");
}

#[tokio::test(flavor = "multi_thread")]
async fn advanced_kill_switch_states() {
    let o = same(
        &[
            Step::Login("good"),
            kill_switch("advanced"),
            fastest(),
            Step::Disconnect,
            kill_switch("off"),
        ],
        |_| {},
    )
    .await;
    assert!(o[1].kill_switch_active, "advanced, disconnected");
    assert!(o[2].kill_switch_active && o[2].connection_state == "connected");
    assert!(o[3].kill_switch_active, "advanced, after Disconnect");
    assert!(!o[4].kill_switch_active, "off");
}

#[tokio::test(flavor = "multi_thread")]
async fn tunnel_lost_keeps_the_kill_switch() {
    let o = same(
        &[
            Step::Login("good"),
            kill_switch("standard"),
            country("SE"),
            Step::TunnelLost,
            Step::Disconnect,
        ],
        |_| {},
    )
    .await;
    assert!(
        o[3].states.contains(&"reconnecting".to_string()),
        "{:?}",
        o[3].states
    );
    assert_eq!(o[3].connection_state, "connected");
    assert_eq!(o[3].last_error_code, "tunnel-lost");
    assert!(o[3].kill_switch_active);
    assert!(!o[4].kill_switch_active);
}

#[tokio::test(flavor = "multi_thread")]
async fn protection_applied_follows_the_helper() {
    let o = same(
        &[
            Step::Login("good"),
            kill_switch("standard"),
            Step::SetSettings(vec![(keys::ALLOW_LAN, value(false))]),
            Step::SetSettings(vec![
                (keys::SPLIT_TUNNELING, value("exclude")),
                (keys::SPLIT_EXCLUDE_IPS, value(vec!["10.0.0.0/8"])),
            ]),
            fastest(),
            Step::SetSettings(vec![(keys::SPLIT_TUNNELING, value("off"))]),
            Step::Disconnect,
        ],
        |_| {},
    )
    .await;
    assert_eq!(
        key(&o[1].protection_applied, keys::KILL_SWITCH),
        "\"standard\""
    );
    assert_eq!(key(&o[2].protection_applied, keys::ALLOW_LAN), "false");
    assert_eq!(
        key(&o[3].protection_applied, keys::SPLIT_TUNNELING),
        "\"exclude\""
    );
    assert_eq!(
        key(&o[5].protection_applied, keys::SPLIT_TUNNELING),
        "\"off\""
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn refused_change_keeps_protection_applied() {
    let o = same(
        &[
            Step::Helper(FakeHelperMode::Refuse("not-authorized")),
            kill_switch("standard"),
            Step::SetSettings(vec![(keys::ALLOW_LAN, value(false))]),
            Step::Helper(FakeHelperMode::Ready),
            kill_switch("off"),
            Step::Helper(FakeHelperMode::Missing),
            kill_switch("advanced"),
            Step::Helper(FakeHelperMode::Refuse("failed")),
            Step::SetSettings(vec![(keys::ALLOW_LAN, value(true))]),
        ],
        |_| {},
    )
    .await;
    assert_eq!(key(&o[1].settings, keys::KILL_SWITCH), "\"standard\"");
    assert_eq!(key(&o[1].protection_applied, keys::KILL_SWITCH), "\"off\"");
    assert_eq!(o[1].helper_state, "not-authorized");
    assert_eq!(o[1].last_error_code, "not-authorized");
    assert_eq!(key(&o[2].protection_applied, keys::ALLOW_LAN), "true");
    // Off, with nothing in place: no call, so the state stays, and what is
    // in effect is what the settings say.
    assert_eq!(o[4].helper_state, "not-authorized");
    assert_eq!(key(&o[4].protection_applied, keys::KILL_SWITCH), "\"off\"");
    assert_eq!(key(&o[4].protection_applied, keys::ALLOW_LAN), "false");
    assert_eq!(o[6].helper_state, "unavailable");
    assert_eq!(o[6].last_error_code, "helper");
    assert_eq!(o[8].helper_state, "failed");
}

#[tokio::test(flavor = "multi_thread")]
async fn slow_helper_then_ready() {
    let o = same(
        &[
            Step::Login("good"),
            Step::Helper(FakeHelperMode::Slow(Duration::from_millis(400))),
            kill_switch("standard"),
            fastest(),
            Step::Helper(FakeHelperMode::Ready),
            Step::Disconnect,
            kill_switch("off"),
        ],
        |_| {},
    )
    .await;
    assert_eq!(
        key(&o[2].protection_applied, keys::KILL_SWITCH),
        "\"standard\""
    );
    assert!(o[3].kill_switch_active && o[3].connection_state == "connected");
    assert!(!o[6].kill_switch_active);
}

// After `velia-helper --recover` no page shows a
// kill switch in effect; the next accepted change shows its value.
#[tokio::test(flavor = "multi_thread")]
async fn recovery_clears_protection_applied() {
    let o = same(
        &[
            Step::Login("good"),
            kill_switch("advanced"),
            Step::Recovered,
            kill_switch("standard"),
        ],
        |_| {},
    )
    .await;
    assert!(o[1].kill_switch_active);
    assert!(!o[2].kill_switch_active);
    assert_eq!(key(&o[2].settings, keys::KILL_SWITCH), "\"advanced\"");
    assert_eq!(key(&o[2].protection_applied, keys::KILL_SWITCH), "\"off\"");
    assert_eq!(
        key(&o[2].protection_applied, keys::SPLIT_TUNNELING),
        "\"off\""
    );
    assert_eq!(o[2].helper_state, "ready");
    assert_eq!(
        key(&o[3].protection_applied, keys::KILL_SWITCH),
        "\"standard\""
    );
}

// What `ProtectionApplied` holds for the
// standard kill switch while disconnected. Accepted, it shows `standard`,
// also after a connection ended; after `--recover` it shows `off` although
// standard holds nothing while disconnected anyway (the settings view reads
// it as in effect then); the next Connect applies it again.
#[tokio::test(flavor = "multi_thread")]
async fn standard_kill_switch_while_disconnected() {
    let o = same(
        &[
            Step::Login("good"),
            kill_switch("standard"),
            fastest(),
            Step::Disconnect,
            Step::Recovered,
            fastest(),
            Step::Disconnect,
        ],
        |_| {},
    )
    .await;
    ready(&o);
    for i in [1, 3] {
        assert_eq!(o[i].connection_state, "disconnected", "step {i}");
        assert!(!o[i].kill_switch_active, "step {i}");
        assert_eq!(
            key(&o[i].protection_applied, keys::KILL_SWITCH),
            "\"standard\"",
            "step {i}"
        );
    }
    assert!(!o[4].kill_switch_active);
    assert_eq!(key(&o[4].protection_applied, keys::KILL_SWITCH), "\"off\"");
    assert_eq!(o[4].helper_state, "ready");
    assert!(o[5].kill_switch_active && o[5].connection_state == "connected");
    assert_eq!(
        key(&o[5].protection_applied, keys::KILL_SWITCH),
        "\"standard\""
    );
    assert_eq!(
        key(&o[6].protection_applied, keys::KILL_SWITCH),
        "\"standard\""
    );
}

// The kill switch while the connection moves, with
// a service that answers late: `connecting` without it until the service
// took the policy, `disconnected` with it until the service let go.
#[tokio::test(flavor = "multi_thread")]
async fn slow_helper_holds_the_transitions() {
    let o = same(
        &[
            Step::Login("good"),
            kill_switch("standard"),
            Step::Helper(FakeHelperMode::Slow(Duration::from_millis(200))),
            fastest(),
            Step::Disconnect,
            fastest(),
            Step::Logout,
        ],
        |_| {},
    )
    .await;
    let connect = [
        "connecting ks=false helper=ready",
        "connecting ks=true helper=ready",
        "connected ks=true helper=ready",
    ];
    assert_eq!(o[3].transitions, connect);
    let release = [
        "disconnecting ks=true helper=ready",
        "disconnected ks=true helper=ready",
        "disconnected ks=false helper=ready",
    ];
    assert_eq!(o[4].transitions, release);
    assert_eq!(o[5].transitions, connect);
    assert_eq!(o[6].transitions, release);
    assert_eq!(o[6].session_state, "logged-out");
}

#[tokio::test(flavor = "multi_thread")]
async fn disable_kill_switch_clears_everything() {
    let o = same(
        &[
            kill_switch("advanced"),
            Step::DisableKillSwitch,
            Step::Login("good"),
            kill_switch("standard"),
            fastest(),
            Step::DisableKillSwitch,
            Step::Disconnect,
            Step::Helper(FakeHelperMode::Refuse("not-authorized")),
            Step::DisableKillSwitch,
        ],
        |_| {},
    )
    .await;
    assert_eq!(key(&o[1].settings, keys::KILL_SWITCH), "\"off\"");
    assert!(!o[1].kill_switch_active);
    assert!(o[4].kill_switch_active);
    assert!(!o[5].kill_switch_active, "disabled while connected");
    assert_eq!(key(&o[5].protection_applied, keys::KILL_SWITCH), "\"off\"");
    assert_eq!(o[8].last_error_code, "call:NotAuthorized");
}

#[tokio::test(flavor = "multi_thread")]
async fn pending_settings_while_connected() {
    let o = same(
        &[
            Step::Login("good"),
            fastest(),
            Step::SetSettings(vec![(keys::IPV6, value(false))]),
            Step::SetSettings(vec![(keys::IPV6, value(true))]),
            Step::SetSettings(vec![(keys::CUSTOM_DNS, value(vec!["9.9.9.9"]))]),
            Step::SetSettings(vec![(keys::PROTOCOL, value("wireguard"))]),
            Step::Reconnect,
            Step::Disconnect,
            Step::SetSettings(vec![(keys::IPV6, value(false))]),
        ],
        |_| {},
    )
    .await;
    assert_eq!(o[2].pending, ["Ipv6"]);
    assert_eq!(o[2].reply, "pending [\"Ipv6\"]");
    assert!(o[3].pending.is_empty());
    assert_eq!(o[4].pending, ["CustomDns"]);
    assert_eq!(o[5].pending, ["CustomDns", "Protocol"]);
    assert!(o[6].pending.is_empty(), "Reconnect applies them");
    assert!(o[8].pending.is_empty() && o[8].reply == "pending []");
}

#[tokio::test(flavor = "multi_thread")]
async fn reset_settings() {
    let o = same(
        &[
            Step::Login("good"),
            Step::SetSettings(vec![
                (keys::KILL_SWITCH, value("standard")),
                (keys::AUTO_CONNECT, value(true)),
                (keys::TRUSTED_NETWORKS, value(vec!["Casa"])),
                (keys::NET_SHIELD, value(1_u32)),
            ]),
            country("SE"),
            Step::SetSettings(vec![(keys::IPV6, value(false))]),
            Step::ResetSettings,
            Step::Disconnect,
            Step::ResetSettings,
        ],
        |_| {},
    )
    .await;
    assert_eq!(o[4].reply, "pending [\"Ipv6\"]");
    assert!(o[4].pending.is_empty());
    assert_eq!(key(&o[4].settings, keys::KILL_SWITCH), "\"off\"");
    assert_eq!(key(&o[4].protection_applied, keys::KILL_SWITCH), "\"off\"");
    assert_eq!(key(&o[4].settings, keys::TRUSTED_NETWORKS), "[]");
    assert_eq!(o[4].recents.len(), 1, "the recents stay");
}

#[tokio::test(flavor = "multi_thread")]
async fn default_connection_targets() {
    let o = same(
        &[
            Step::Login("good"),
            default(),
            Step::Disconnect,
            default_connection(&[(keys::COUNTRY, text("se"))]),
            default(),
            Step::Disconnect,
            country("IT"),
            Step::Disconnect,
            default_connection(&[(keys::LAST, flag(true))]),
            default(),
            Step::Disconnect,
            default_connection(&[(keys::COUNTRY, text("US")), (keys::STATE, text("New York"))]),
            default(),
            Step::Connect(target(&[
                (keys::DEFAULT, flag(true)),
                (keys::SWITCH, flag(true)),
            ])),
            Step::Disconnect,
            Step::Connect(target(&[
                (keys::COUNTRY, text("CH")),
                (keys::STATE, text("Nowhere")),
            ])),
            Step::Connect(target(&[
                (keys::DEFAULT, flag(true)),
                (keys::COUNTRY, text("CH")),
            ])),
        ],
        |_| {},
    )
    .await;
    assert_eq!(o[1].server, "SE#1", "the fastest");
    assert_eq!(
        key(&o[3].settings, keys::DEFAULT_CONNECTION),
        "{Country: \"SE\"}"
    );
    assert_eq!(o[4].server, "SE#1");
    assert_eq!(o[6].server, "IT#1");
    assert_eq!(o[9].server, "IT#1", "the last connection");
    assert_eq!(o[12].server, "US-NY#1");
    assert_eq!(o[13].server, "US-NY#1");
    assert_eq!(o[15].last_error_code, "call:NoServer");
    assert_eq!(o[16].last_error_code, "call:InvalidArguments");
    assert!(
        o.iter()
            .all(|o| o.recents.iter().all(|r| !r.contains("Default")))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn recents_after_connect_and_logout() {
    let o = same(
        &[
            Step::Login("good"),
            country("ch"),
            Step::Disconnect,
            country("CH"),
            Step::Disconnect,
            Step::Connect(target(&[(keys::SERVER, text("IT#1"))])),
            Step::Disconnect,
            Step::Logout,
            Step::Login("good"),
        ],
        |_| {},
    )
    .await;
    assert_eq!(o[4].recents.len(), 1, "ch and CH are one recent");
    assert_eq!(o[6].recents.len(), 2);
    assert!(o[7].recents.is_empty() && o[8].recents.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn wifi_defaults() {
    // Outside NetworkManager: `Wifi` is empty in both.
    let script = [
        Step::Helper(FakeHelperMode::Ready),
        Step::Login("good"),
        Step::SetSettings(vec![(keys::TRUSTED_NETWORKS, value(vec!["Casa"]))]),
    ];
    let real = real(|_| {}).await;
    let fake = fake().await;
    let real = run(&real, &script).await;
    let fake = run(&fake, &script).await;
    ready(&real);
    assert!(real.iter().all(|o| o.wifi.is_empty()), "{real:#?}");
    assert_eq!(real, fake);
}

#[tokio::test(flavor = "multi_thread")]
async fn captcha_then_login() {
    let o = same(
        &[
            Step::Login("captcha"),
            Step::LoginWithToken("captcha", "solved"),
        ],
        |config| {
            config.password = "captcha".into();
            config.captcha_first = true;
        },
    )
    .await;
    assert_eq!(o[0].reply, "human-verification-required [\"captcha\"]");
    assert_eq!(o[1].session_state, "logged-in");
}

#[tokio::test(flavor = "multi_thread")]
async fn security_key_only_then_logout() {
    let o = same(&[Step::Login("fido2"), Step::Logout], |config| {
        config.password = "fido2".into();
        config.fido2 = true;
    })
    .await;
    assert_eq!(o[0].reply, "two-factor-required [\"fido2\"]");
    assert_eq!(o[0].session_state, "two-factor-required");
    assert_eq!(o[1].session_state, "logged-out");
}

// "Off" and a reset refused by the service while the
// standard kill switch holds a connection, for each way the service refuses:
// what the pages show after the refusal (the settings, what the kernel holds,
// the service's state, the error) is the real daemon's.
#[tokio::test(flavor = "multi_thread")]
async fn refused_disable_and_reset_while_connected() {
    let o = same(
        &[
            Step::Login("good"),
            kill_switch("standard"),
            fastest(),
            Step::Helper(FakeHelperMode::Refuse("not-authorized")),
            Step::DisableKillSwitch,
            Step::ResetSettings,
            Step::Helper(FakeHelperMode::Refuse("failed")),
            Step::DisableKillSwitch,
        ],
        |_| {},
    )
    .await;
    ready(&o);
    // "Off" refused: the level and the block stay.
    assert_eq!(key(&o[4].settings, keys::KILL_SWITCH), "\"standard\"");
    assert!(o[4].kill_switch_active);
    assert_eq!(o[4].helper_state, "ready");
    assert_eq!(o[4].last_error_code, "call:NotAuthorized");
    // The reset saves "off" while the kernel still holds the block.
    assert_eq!(key(&o[5].settings, keys::KILL_SWITCH), "\"off\"");
    assert_eq!(
        key(&o[5].protection_applied, keys::KILL_SWITCH),
        "\"standard\""
    );
    assert!(o[5].kill_switch_active);
    assert_eq!(o[5].helper_state, "not-authorized");
    assert_eq!(o[5].last_error_code, "not-authorized");
    // A failing service answers "Off" with `Internal`.
    assert!(o[7].kill_switch_active);
    assert_eq!(o[7].helper_state, "failed");
    assert_eq!(o[7].last_error_code, "call:Internal");
}
