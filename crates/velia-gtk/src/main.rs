//! Velia for GNOME: a GTK 4 and libadwaita window over `velia-daemon`. It
//! holds no VPN logic and never talks to Proton itself, as the Qt app.

mod about;
mod actions;
mod connection;
mod core;
mod countries;
mod desktop;
mod i18n;
mod locations;
mod login;
mod map;
mod preferences;
mod profiles;
mod settings;
mod text;
mod window;
mod window_size;

use std::path::PathBuf;
use std::sync::Arc;

use adw::prelude::*;
use gtk::{gio, glib};
use tokio::sync::mpsc;
use velia_captcha::{QmlCaptchaSolver, Runtime, SOLVE_TIMEOUT};
use velia_client::app_service::{Claim, claim};
use velia_client::captcha::WindowSolver;
use velia_client::client::{Bus, Captcha, runtime};

use crate::core::Core;

/// The id of the desktop file and of the window: the Qt app has the plain
/// one, and both may be installed.
pub const APP_ID: &str = concat!(velia_core::app_id!(), ".Gtk");
const RESOURCES: &str = "/io/github/paol0b/Velia/Gtk";
const USAGE: &str = "usage: velia-gtk [--compact | --version]";

/// What the daemon asks through `App1`.
enum Outside {
    Show,
    Quit,
}

/// Owns `io.github.paol0b.Velia` and serves `App1`, for the tray icon of the
/// daemon. With the Qt app running the name is taken, and this app goes on
/// without it. The window is one and adaptive: every mode shows it.
fn serve_app1(app: &adw::Application) {
    let (tx, mut rx) = mpsc::unbounded_channel();
    runtime().spawn(async move {
        let Ok(conn) = zbus::Connection::session().await else {
            return;
        };
        let quit = tx.clone();
        let claimed = claim(
            &conn,
            Arc::new(move |_mode: &str| {
                let _ = tx.send(Outside::Show);
            }),
            Arc::new(move || {
                let _ = quit.send(Outside::Quit);
            }),
        )
        .await;
        if let Ok(Claim::Owner(service)) = claimed {
            // The name stays with the connection until the process ends.
            std::mem::forget(service);
        }
    });
    let app = app.clone();
    glib::spawn_future_local(async move {
        while let Some(asked) = rx.recv().await {
            match asked {
                Outside::Show => app.activate(),
                Outside::Quit => app.quit(),
            }
        }
    });
}

/// The CAPTCHA window is a program of its own next to this one.
fn captcha_window() -> Result<(QmlCaptchaSolver, Runtime), String> {
    let program = std::env::current_exe()
        .map_err(|e| format!("cannot find this program: {e}"))?
        .with_file_name("velia-gtk-captcha");
    if !program.is_file() {
        return Err(format!("{} is missing", program.display()));
    }
    let runtime = Runtime {
        program,
        args: Vec::new(),
    };
    // The program shows its own window: there is no QML file.
    Ok((QmlCaptchaSolver::new(PathBuf::new()), runtime))
}

fn main() -> glib::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] | ["--compact"] => {}
        ["--version"] => {
            println!("velia-gtk {}", env!("CARGO_PKG_VERSION"));
            return glib::ExitCode::SUCCESS;
        }
        _ => {
            eprintln!("{USAGE}");
            return glib::ExitCode::from(2);
        }
    }

    glib::set_application_name("Velia");
    gio::resources_register_include!("velia-gtk.gresource").expect("the resources of the app");
    let app = adw::Application::builder()
        .application_id(APP_ID)
        .resource_base_path(RESOURCES)
        .build();
    app.connect_startup(|app| {
        desktop::adapt();
        Core::start(
            Bus::Session,
            Captcha {
                solver: Arc::new(WindowSolver::new(captcha_window)),
                deadline: SOLVE_TIMEOUT,
            },
        );
        actions::install(app);
        serve_app1(app);
    });
    app.connect_activate(window::present);
    app.connect_shutdown(|_| core::core().forget_login());
    app.run_with_args::<&str>(&[])
}
