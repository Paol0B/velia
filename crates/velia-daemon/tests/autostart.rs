//! The autostart file of `OpenWindowAtLogin` and the automatic connection
//! once per graphical session, on a private bus with fakes.

mod common;

use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use common::fake_tunnel::{FakeTunnel, Knobs};
use common::*;
use tempfile::TempDir;
use velia_dbus::{connection_state, keys, session_state};
use velia_testkit::{FakeConfig, FakeProton};
use zbus::Variant;

fn without_two_factor() -> FakeConfig {
    FakeConfig {
        totp: None,
        ..FakeConfig::default()
    }
}

const FILE_NAME: &str = "io.github.paol0b.Velia.desktop";

/// The program the daemon starts at login: the `velia` next to it.
fn velia_program() -> PathBuf {
    std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .join("velia")
}

/// A daemon whose `config_dir` is `home/config`, so that its autostart
/// folder is `home/autostart`.
async fn daemon_in(home: &Path, fake: &FakeProton, settings: &str) -> TestDaemon {
    let config = home.join("config");
    std::fs::create_dir_all(&config).unwrap();
    std::fs::write(config.join("settings.toml"), settings).unwrap();
    TestDaemon::new(fake)
        .config(|c| {
            c.config_dir = config;
            c.autostart = true;
        })
        .start()
        .await
}

fn entry(home: &Path) -> Option<String> {
    std::fs::read_to_string(home.join("autostart").join(FILE_NAME)).ok()
}

async fn open_at_login(t: &TestDaemon, on: bool) {
    t.proxy
        .set_settings(HashMap::from([(
            keys::OPEN_WINDOW_AT_LOGIN,
            Variant::from(on),
        )]))
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn autostart_file_follows_the_setting() {
    let fake = FakeProton::start(without_two_factor()).await;
    let home = TempDir::new().unwrap();
    // Files of other programs, and one that only looks like ours.
    let folder = home.path().join("autostart");
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(
        folder.join("other.desktop"),
        "[Desktop Entry]\nName=Other\n",
    )
    .unwrap();
    std::fs::write(folder.join("io.github.paol0b.Velia.desktop.bak"), "mine").unwrap();

    let t = daemon_in(home.path(), &fake, "").await;
    // Off by default: nothing is written.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(entry(home.path()).is_none());

    open_at_login(&t, true).await;
    wait_for("the autostart file", async || entry(home.path()).is_some()).await;
    let text = entry(home.path()).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines[0], "[Desktop Entry]");
    for wanted in [
        "Type=Application".to_string(),
        "Name=Velia".to_string(),
        format!("Exec={}", velia_program().display()),
        "Icon=io.github.paol0b.Velia".to_string(),
        "NoDisplay=true".to_string(),
        "X-KDE-autostart-phase=2".to_string(),
    ] {
        assert!(lines.contains(&wanted.as_str()), "{wanted}\n{text}");
    }
    let mode = std::fs::metadata(folder.join(FILE_NAME))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o644);

    open_at_login(&t, false).await;
    wait_for("the autostart file gone", async || {
        entry(home.path()).is_none()
    })
    .await;
    // Nothing else was touched, and no temporary file is left.
    let mut names: Vec<String> = std::fs::read_dir(&folder)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(
        names,
        ["io.github.paol0b.Velia.desktop.bak", "other.desktop"]
    );
    assert_eq!(
        std::fs::read_to_string(folder.join("other.desktop")).unwrap(),
        "[Desktop Entry]\nName=Other\n"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_setting_written_by_an_earlier_run_is_applied_at_start() {
    let fake = FakeProton::start(without_two_factor()).await;
    let home = TempDir::new().unwrap();
    let _t = daemon_in(home.path(), &fake, "open_window_at_login = true\n").await;
    wait_for("the autostart file", async || entry(home.path()).is_some()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn autostart_off_in_the_configuration_writes_nothing() {
    let fake = FakeProton::start(without_two_factor()).await;
    let home = TempDir::new().unwrap();
    let config = home.path().join("config");
    std::fs::create_dir_all(&config).unwrap();
    std::fs::write(
        config.join("settings.toml"),
        "open_window_at_login = true\n",
    )
    .unwrap();
    let t = TestDaemon::new(&fake)
        .config(|c| c.config_dir = config)
        .start()
        .await;
    open_at_login(&t, true).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!home.path().join("autostart").exists());
}

/// A daemon with the saved session of `fake`, whose runtime folder is
/// `runtime`.
async fn restored_daemon(
    fake: &FakeProton,
    runtime: &Path,
    tunnel: &Arc<FakeTunnel>,
    settings: &str,
) -> TestDaemon {
    let session = fake_session(fake).await;
    let runtime = runtime.to_path_buf();
    TestDaemon::new(fake)
        .store(MemoryStore::with_session(&session))
        .tunnel(tunnel.clone())
        .settings_file(settings)
        .config(|c| {
            c.autostart = true;
            c.runtime_dir = Some(runtime);
        })
        .start()
        .await
}

async fn wait_for_connection_state(t: &TestDaemon, expected: &str) {
    wait_until::<String>(&t.proxy, "ConnectionState", |s| s == expected).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn auto_connect_once_per_session() {
    let fake = FakeProton::start(without_two_factor()).await;
    let runtime = TempDir::new().unwrap();

    // The restored session connects once, to `DefaultConnection`.
    let tunnel = FakeTunnel::new(Knobs::default());
    let t = restored_daemon(&fake, runtime.path(), &tunnel, "auto_connect = true\n").await;
    wait_for_connection_state(&t, connection_state::CONNECTED).await;
    assert_eq!(tunnel.ups_started(), 1);
    drop(t);

    // The daemon starts again in the same graphical session: nothing.
    let again = FakeTunnel::new(Knobs::default());
    let t = restored_daemon(&fake, runtime.path(), &again, "auto_connect = true\n").await;
    wait_for_session_state(&t.proxy, session_state::LOGGED_IN).await;
    tokio::time::sleep(QUIET_START).await;
    assert_eq!(again.ups_started(), 0);
    assert_eq!(
        t.proxy.connection_state().await.unwrap(),
        connection_state::DISCONNECTED
    );
    drop(t);

    // A new graphical session (another runtime folder) connects again.
    let next_session = TempDir::new().unwrap();
    let third = FakeTunnel::new(Knobs::default());
    let t = restored_daemon(&fake, next_session.path(), &third, "auto_connect = true\n").await;
    wait_for_connection_state(&t, connection_state::CONNECTED).await;
    assert_eq!(third.ups_started(), 1);
}

const QUIET_START: Duration = Duration::from_millis(700);

#[tokio::test(flavor = "multi_thread")]
async fn auto_connect_is_off_by_default() {
    let fake = FakeProton::start(without_two_factor()).await;
    let runtime = TempDir::new().unwrap();
    let tunnel = FakeTunnel::new(Knobs::default());
    let t = restored_daemon(&fake, runtime.path(), &tunnel, "").await;
    wait_for_session_state(&t.proxy, session_state::LOGGED_IN).await;
    tokio::time::sleep(QUIET_START).await;
    assert_eq!(tunnel.ups_started(), 0);
    // The session without the file's key: the setting is false.
    let settings = t.proxy.settings().await.unwrap();
    assert!(!bool::try_from(settings[keys::AUTO_CONNECT].clone()).unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_manual_login_does_not_connect() {
    let fake = FakeProton::start(without_two_factor()).await;
    let runtime = TempDir::new().unwrap();
    let tunnel = FakeTunnel::new(Knobs::default());
    let runtime_path = runtime.path().to_path_buf();
    let t = TestDaemon::new(&fake)
        .tunnel(tunnel.clone())
        .settings_file("auto_connect = true\n")
        .config(|c| {
            c.autostart = true;
            c.runtime_dir = Some(runtime_path);
        })
        .start()
        .await;
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    wait_for_session_state(&t.proxy, session_state::LOGGED_IN).await;
    tokio::time::sleep(QUIET_START).await;
    assert_eq!(tunnel.ups_started(), 0);
    assert_eq!(
        t.proxy.connection_state().await.unwrap(),
        connection_state::DISCONNECTED
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_resumed_at_start_is_left_alone() {
    let fake = FakeProton::start(without_two_factor()).await;
    let runtime = TempDir::new().unwrap();
    let tunnel = FakeTunnel::new(Knobs {
        preexisting: Some(FakeTunnel::handle(
            "Velia CH#1",
            "wireguard",
            Some("velia0"),
        )),
        ..Knobs::default()
    });
    let t = restored_daemon(&fake, runtime.path(), &tunnel, "auto_connect = true\n").await;
    wait_for_connection_state(&t, connection_state::CONNECTED).await;
    wait_for_session_state(&t.proxy, session_state::LOGGED_IN).await;
    tokio::time::sleep(QUIET_START).await;
    assert_eq!(tunnel.ups_started(), 0);
    assert_eq!(
        t.proxy.connection_state().await.unwrap(),
        connection_state::CONNECTED
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn auto_connect_respects_a_disconnect_before_the_restart() {
    // The marker outlives the daemon: a user who disconnected is not
    // connected again by a restart of the daemon in the same session.
    let fake = FakeProton::start(without_two_factor()).await;
    let runtime = TempDir::new().unwrap();
    let tunnel = FakeTunnel::new(Knobs::default());
    let t = restored_daemon(&fake, runtime.path(), &tunnel, "auto_connect = true\n").await;
    wait_for_connection_state(&t, connection_state::CONNECTED).await;
    t.proxy.disconnect().await.unwrap();
    wait_for_connection_state(&t, connection_state::DISCONNECTED).await;
    tokio::time::sleep(QUIET_START).await;
    assert_eq!(tunnel.ups_started(), 1);
}
