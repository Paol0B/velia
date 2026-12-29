//! Serves the fake `velia-daemon` on a private session bus, for the
//! preview of the app and its gallery.
//!
//! `velia-fake-daemon --scenario <name> [--servers <n> | --world]`
//!
//! It serves on the bus of `DBUS_SESSION_BUS_ADDRESS` until SIGTERM or
//! SIGINT, and refuses to start (exit code 2) unless that address is the one
//! of a private bus, as `velia_testkit::PrivateBus` makes it: exactly one
//! `unix:path=` address (no list, no other transport, no abstract socket)
//! whose socket, with every symlink and `..` resolved, lies directly in the
//! folder given in `VELIA_PRIVATE_BUS_DIR`, also resolved. That folder may not
//! be `$XDG_RUNTIME_DIR`, `/run`, `/run/user/<uid>`, nor any folder that holds
//! the user's session bus socket, and the socket may not be that one,
//! however it is spelled. The user's own session bus is never touched.
//! `--servers <n>` puts `n` generated servers in each country of the
//! scenario; `--world` a list the size of the real one.

use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use tokio::signal::unix::{SignalKind, signal};
use velia_testkit::{FakeDaemon, Scenario, scenario_country_servers, world_servers};

const REFUSAL: &str = "refusing to run on the user's session bus";

fn usage(problem: &str) -> ExitCode {
    eprintln!("velia-fake-daemon: {problem}");
    let names: Vec<&str> = Scenario::all().map(|s| s.name()).collect();
    eprintln!(
        "usage: velia-fake-daemon --scenario <name> [--servers <n> | --world]\nscenarios: {}",
        names.join(", ")
    );
    ExitCode::from(2)
}

/// The socket of `address`, resolved, if it is a private bus in `dir`;
/// otherwise why not. `runtime` is `$XDG_RUNTIME_DIR` and `uid` the user's:
/// they tell where the user's own session bus is.
fn private_socket(
    address: &str,
    dir: &str,
    runtime: Option<&str>,
    uid: u32,
) -> Result<PathBuf, String> {
    if address.contains(';') {
        return Err("the address is a list".into());
    }
    let Some(keys) = address.strip_prefix("unix:") else {
        return Err("the address is not a unix: address".into());
    };
    let mut path = None;
    for pair in keys.split(',') {
        match pair.split_once('=') {
            Some(("path", value)) if path.is_none() && !value.is_empty() => path = Some(value),
            Some(("guid", _)) => {}
            _ => return Err(format!("the address may hold one path= only, not {pair:?}")),
        }
    }
    let Some(path) = path else {
        return Err("the address names no path".into());
    };
    if dir.is_empty() {
        return Err("VELIA_PRIVATE_BUS_DIR is not set".into());
    }
    let folder = std::fs::canonicalize(dir)
        .map_err(|e| format!("VELIA_PRIVATE_BUS_DIR cannot be resolved: {e}"))?;
    let socket =
        std::fs::canonicalize(path).map_err(|e| format!("the socket cannot be resolved: {e}"))?;
    let is_socket = std::fs::metadata(&socket)
        .map(|m| m.file_type().is_socket())
        .unwrap_or(false);
    if !is_socket {
        return Err("the path is not a socket".into());
    }
    if socket.parent() != Some(folder.as_path()) {
        return Err("the socket is not directly in VELIA_PRIVATE_BUS_DIR".into());
    }
    let user = PathBuf::from(format!("/run/user/{uid}"));
    let mut forbidden = vec![PathBuf::from("/"), PathBuf::from("/run"), user.clone()];
    let mut user_buses = vec![user.join("bus")];
    if let Some(runtime) = runtime.filter(|r| !r.is_empty()) {
        forbidden.push(PathBuf::from(runtime));
        user_buses.push(Path::new(runtime).join("bus"));
    }
    let resolved = |paths: Vec<PathBuf>| -> Vec<PathBuf> {
        paths
            .into_iter()
            .flat_map(|p| {
                let canonical = std::fs::canonicalize(&p).ok();
                std::iter::once(p).chain(canonical)
            })
            .collect()
    };
    if resolved(forbidden).contains(&folder) {
        return Err("VELIA_PRIVATE_BUS_DIR is a folder of the user's session".into());
    }
    for bus in resolved(user_buses) {
        if socket == bus {
            return Err("the socket is the user's session bus".into());
        }
        if bus.starts_with(&folder) {
            return Err("VELIA_PRIVATE_BUS_DIR holds the user's session bus".into());
        }
    }
    Ok(socket)
}

/// The id of the user running this program.
fn uid() -> u32 {
    std::fs::metadata("/proc/self").map_or(u32::MAX, |m| m.uid())
}

#[tokio::main]
async fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let mut scenario = None;
    let mut servers = None;
    let mut world = false;
    while let Some(arg) = args.next() {
        if arg == "--world" {
            world = true;
            continue;
        }
        match (arg.as_str(), args.next()) {
            ("--scenario", Some(name)) => match Scenario::from_name(&name) {
                Some(found) => scenario = Some(found),
                None => return usage(&format!("unknown scenario {name:?}")),
            },
            ("--servers", Some(count)) => match count.parse::<usize>() {
                Ok(count) => servers = Some(count),
                Err(_) => return usage(&format!("--servers takes a number, not {count:?}")),
            },
            (other, _) => return usage(&format!("unexpected argument {other:?}")),
        }
    }
    let Some(scenario) = scenario else {
        return usage("--scenario is needed");
    };

    let address = std::env::var("DBUS_SESSION_BUS_ADDRESS").unwrap_or_default();
    let dir = std::env::var("VELIA_PRIVATE_BUS_DIR").unwrap_or_default();
    let runtime = std::env::var("XDG_RUNTIME_DIR").ok();
    let socket = match private_socket(&address, &dir, runtime.as_deref(), uid()) {
        Ok(socket) => socket,
        Err(why) => {
            eprintln!(
                "velia-fake-daemon: {REFUSAL}: {why}; DBUS_SESSION_BUS_ADDRESS must be one \
                 unix:path= address of a socket directly in VELIA_PRIVATE_BUS_DIR"
            );
            return ExitCode::from(2);
        }
    };

    // The checked socket itself, not the address again.
    let checked = format!("unix:path={}", socket.display());
    let conn = zbus::connection::Builder::address(checked.as_str())
        .build()
        .await;
    let conn = match conn {
        Ok(conn) => conn,
        Err(e) => {
            eprintln!("velia-fake-daemon: cannot connect to the private bus: {e}");
            return ExitCode::FAILURE;
        }
    };
    let fake = match FakeDaemon::serve(&conn, scenario).await {
        Ok(fake) => fake,
        Err(e) => {
            eprintln!("velia-fake-daemon: cannot serve: {e}");
            return ExitCode::FAILURE;
        }
    };
    if let Some(count) = servers {
        fake.set_servers(scenario_country_servers(count, 1));
    }
    if world {
        fake.set_servers(world_servers());
    }

    let (Ok(mut term), Ok(mut interrupt)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) else {
        eprintln!("velia-fake-daemon: cannot follow SIGTERM");
        return ExitCode::FAILURE;
    };
    tokio::select! {
        _ = term.recv() => {}
        _ = interrupt.recv() => {}
    }
    if let Err(e) = fake.stop().await {
        eprintln!("velia-fake-daemon: cannot release the name: {e}");
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_socket_directly_in_the_folder_is_private() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("dbus-1");
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let text = dir.path().display().to_string();
        let address = format!("unix:path={},guid=00", socket.display());
        let check = |address: &str, dir: &str, runtime: Option<&str>| {
            private_socket(address, dir, runtime, 4_000_000)
        };
        assert_eq!(
            check(&address, &text, None).unwrap(),
            std::fs::canonicalize(&socket).unwrap()
        );
        assert!(check(&address, &format!("{text}/"), None).is_ok());
        assert!(check(&address, "", None).is_err());
        assert!(check(&address, "/", None).is_err());
        // The runtime folder of the user, and any folder holding its bus.
        assert!(check(&address, &text, Some(&text)).is_err());
        let parent = dir.path().parent().unwrap().display().to_string();
        assert!(check(&address, &parent, None).is_err());
        assert!(check(&format!("{address};unix:path=/x"), &text, None).is_err());
        assert!(check(&format!("unix:abstract={text}/dbus-1"), &text, None).is_err());
        assert!(check(&format!("{address},path=/x"), &text, None).is_err());
        assert!(check("tcp:host=127.0.0.1,port=1", &text, None).is_err());
        let file = dir.path().join("file");
        std::fs::write(&file, "").unwrap();
        assert!(check(&format!("unix:path={}", file.display()), &text, None).is_err());
    }
}
