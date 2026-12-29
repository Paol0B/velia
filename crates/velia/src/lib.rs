//! The Velia app. The modules of `velia-client` and `window_state` hold no
//! Qt type and are tested with `cargo test`; the CXX-Qt objects of `bridge`
//! only translate them for QML.

pub mod app_state;
mod bridge;
pub mod captcha;
mod startup;
#[cfg(feature = "qml-tests")]
pub mod testing;
pub mod window_state;

pub use velia_client::{app_service, apps, client, lists, logs, map_data, settings_view, traffic};

use std::sync::Arc;

use cxx_qt_lib::{QQmlApplicationEngine, QQuickStyle, QString, QUrl};
use velia_dbus::app::{App1Proxy, mode};

use crate::app_service::{Claim, claim};
use crate::bridge::{CoreEvent, core};
use crate::client::runtime;

const USAGE: &str = "usage: velia [--compact | --gallery | --version]";

/// The folder of the app's catalogs (`<dir>/<lang>/LC_MESSAGES/velia.mo`):
/// `VELIA_LOCALE_DIR`, then `<exe dir>/../share/locale`, then, in debug
/// builds only, the build's. `None`: the system's.
fn locale_dir() -> Option<std::path::PathBuf> {
    use std::path::PathBuf;
    let env = std::env::var_os("VELIA_LOCALE_DIR").map(PathBuf::from);
    let installed = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("../share/locale")));
    let build = cfg!(debug_assertions).then(|| PathBuf::from(env!("VELIA_BUILD_LOCALE_DIR")));
    env.into_iter()
        .chain(installed)
        .chain(build)
        .find(|dir| dir.is_dir())
}

/// What the command line asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Start {
    Main,
    Compact,
    Gallery,
    Version,
}

fn parse(args: &[String]) -> Option<Start> {
    match args {
        [] => Some(Start::Main),
        [one] => match one.as_str() {
            "--compact" => Some(Start::Compact),
            "--gallery" => Some(Start::Gallery),
            "--version" => Some(Start::Version),
            _ => None,
        },
        _ => None,
    }
}

/// Owns `io.github.paol0b.Velia` and serves `App1`. `false` when another app
/// owns it: that one was asked to show `mode`.
fn serve_app1(mode: &str) -> bool {
    let claimed = runtime().block_on(async {
        let conn = zbus::connection::Builder::session()
            .method_timeout(velia_dbus::client::CONNECTION_METHOD_TIMEOUT)
            .build()
            .await?;
        let claimed = claim(
            &conn,
            Arc::new(|mode| core().broadcast(CoreEvent::Activate(mode.to_string()))),
            Arc::new(|| core().broadcast(CoreEvent::Quit)),
        )
        .await?;
        if let Claim::AlreadyRunning = claimed {
            App1Proxy::new(&conn).await?.activate(mode).await?;
        }
        zbus::Result::Ok(claimed)
    });
    match claimed {
        Ok(Claim::Owner(service)) => {
            // The name stays with the connection until the process ends.
            std::mem::forget(service);
            true
        }
        Ok(Claim::AlreadyRunning) => false,
        Err(e) => {
            eprintln!("velia: the session bus cannot be used ({e}); going on without it");
            true
        }
    }
}

/// Runs the app and returns its exit code.
pub fn run() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some(captcha::WINDOW_ARG) {
        // A child of the app: the CAPTCHA window and nothing else.
        return bridge::platform::ffi::velia_run_captcha_window(&std::env::args().collect());
    }
    let Some(start) = parse(&args) else {
        eprintln!("{USAGE}");
        return 2;
    };
    let page = match start {
        Start::Version => {
            println!("velia {}", env!("CARGO_PKG_VERSION"));
            return 0;
        }
        Start::Gallery => "Gallery.qml",
        Start::Main | Start::Compact => {
            let mode = if start == Start::Compact {
                mode::COMPACT
            } else {
                mode::MAIN
            };
            if !serve_app1(mode) {
                return 0;
            }
            core().set_compact(start == Start::Compact);
            "Main.qml"
        }
    };

    // A QApplication, as in the QML tests: org.kde.desktop draws with QStyle.
    bridge::platform::ffi::velia_create_application(&std::env::args().collect());

    // Default to the KDE desktop style unless the user chose another one.
    if std::env::var_os("QT_QUICK_CONTROLS_STYLE").is_none() {
        QQuickStyle::set_style(&QString::from("org.kde.desktop"));
    }

    let mut engine = QQmlApplicationEngine::new();
    if let Some(mut engine) = engine.as_mut() {
        let locale = locale_dir()
            .map(|dir| dir.display().to_string())
            .unwrap_or_default();
        bridge::platform::ffi::velia_platform_init(
            engine.as_mut(),
            &QString::from(locale.as_str()),
        );
        engine.as_mut().load(&QUrl::from(
            format!("qrc:/qt/qml/Velia/qml/{page}").as_str(),
        ));
        if std::env::var_os("VELIA_TRACE_STARTUP").is_some_and(|v| v == "1")
            && let Some(start) = startup::process_start_ns()
        {
            bridge::platform::ffi::velia_trace_first_frame(engine, start);
        }
    }

    let code = bridge::platform::ffi::velia_exec_application();
    // A login held for its CAPTCHA goes with the app.
    core().forget_login();
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|a| a.to_string()).collect()
    }

    #[test]
    fn command_line() {
        assert_eq!(parse(&args(&[])), Some(Start::Main));
        assert_eq!(parse(&args(&["--compact"])), Some(Start::Compact));
        assert_eq!(parse(&args(&["--gallery"])), Some(Start::Gallery));
        assert_eq!(parse(&args(&["--version"])), Some(Start::Version));
        assert_eq!(parse(&args(&["--nope"])), None);
        assert_eq!(parse(&args(&["--compact", "--gallery"])), None);
    }
}
