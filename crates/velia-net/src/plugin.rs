//! Detection of Proton's `protun` NetworkManager plugin (`protun.py:439`).

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use crate::profile::PROTUN_SERVICE;

/// The folders NetworkManager reads VPN plugin descriptions from.
pub const VPN_PLUGIN_DIRS: [&str; 2] = ["/usr/lib/NetworkManager/VPN", "/etc/NetworkManager/VPN"];

/// True if one of `dirs` holds a `*.name` file with `service=` the protun
/// service and a `program=` that is an executable file. Reads files:
/// callers use `spawn_blocking`.
pub fn protun_plugin_installed(dirs: &[PathBuf]) -> bool {
    dirs.iter().any(|dir| {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return false;
        };
        entries.flatten().any(|entry| {
            let path = entry.path();
            path.extension().is_some_and(|e| e == "name") && describes_protun(&path)
        })
    })
}

fn describes_protun(file: &Path) -> bool {
    let Ok(text) = std::fs::read_to_string(file) else {
        return false;
    };
    let value = |key: &str| {
        text.lines()
            .find_map(|line| line.trim().strip_prefix(key)?.strip_prefix('='))
            .map(str::trim)
    };
    value("service") == Some(PROTUN_SERVICE)
        && value("program").is_some_and(|program| {
            std::fs::metadata(program)
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn write(dir: &Path, name: &str, body: &str) {
        std::fs::write(dir.join(name), body).unwrap();
    }

    fn program(dir: &Path, mode: u32) -> PathBuf {
        let path = dir.join("nm-protun-service");
        std::fs::write(&path, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    fn name_file(service: &str, program: &Path) -> String {
        format!(
            "[VPN Connection]\nname=protun\nservice={service}\nprogram={}\n",
            program.display()
        )
    }

    #[test]
    fn plugin_detection() {
        let dir = tempfile::tempdir().unwrap();
        let empty = tempfile::tempdir().unwrap();
        let dirs = [empty.path().to_path_buf(), dir.path().to_path_buf()];
        // No file.
        assert!(!protun_plugin_installed(&dirs));
        let exe = program(dir.path(), 0o755);
        write(
            dir.path(),
            "nm-protun.name",
            &name_file(PROTUN_SERVICE, &exe),
        );
        assert!(protun_plugin_installed(&dirs));
        // Another service.
        write(
            dir.path(),
            "nm-protun.name",
            &name_file("org.freedesktop.NetworkManager.openvpn", &exe),
        );
        assert!(!protun_plugin_installed(&dirs));
        // A program that is missing, or that cannot run.
        write(
            dir.path(),
            "nm-protun.name",
            &name_file(PROTUN_SERVICE, &dir.path().join("missing")),
        );
        assert!(!protun_plugin_installed(&dirs));
        let exe = program(dir.path(), 0o644);
        write(
            dir.path(),
            "nm-protun.name",
            &name_file(PROTUN_SERVICE, &exe),
        );
        assert!(!protun_plugin_installed(&dirs));
        // A folder that does not exist.
        assert!(!protun_plugin_installed(&[PathBuf::from(
            "/nonexistent/velia"
        )]));
    }
}
