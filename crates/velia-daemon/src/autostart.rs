//! The XDG autostart file of the setting `OpenWindowAtLogin`:
//! `$XDG_CONFIG_HOME/autostart/io.github.paol0b.Velia.desktop`, written when the
//! setting is on and removed when it is off, at start and at each change of
//! it. The daemon touches this file only.
//!
//! The file starts the app (`velia`, next to `velia-daemon`) in the
//! graphical session, in KDE's second autostart phase; it is hidden from
//! menus (`NoDisplay`). It is written to a temporary file of its own folder
//! and renamed, with mode 0644 whatever the daemon's umask (the unit sets
//! `UMask=0077`).

use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use velia_core::APP_ID;

use crate::Daemon;

/// The folder under the configuration home, and the file's name.
const FOLDER: &str = "autostart";
const FILE_NAME: &str = concat!(velia_core::app_id!(), ".desktop");

/// Writes or removes the autostart file under `config_home` (such as
/// `~/.config`), whose `Exec` is `velia`. A file already as wanted is left
/// as it is.
pub(crate) fn sync(config_home: &Path, velia: &Path, enabled: bool) -> io::Result<()> {
    let folder = config_home.join(FOLDER);
    let file = folder.join(FILE_NAME);
    if !enabled {
        return match std::fs::remove_file(&file) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        };
    }
    let text = entry(velia)?;
    if std::fs::read_to_string(&file).is_ok_and(|current| current == text)
        && std::fs::metadata(&file).is_ok_and(|m| m.permissions().mode() & 0o777 == 0o644)
    {
        return Ok(());
    }
    std::fs::create_dir_all(&folder)?;
    let temporary = folder.join(format!(".{FILE_NAME}.{}.tmp", std::process::id()));
    let written =
        write_file(&temporary, text.as_bytes()).and_then(|()| std::fs::rename(&temporary, &file));
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    written
}

fn write_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .open(path)?;
    // The umask may have cut the mode of a new file.
    file.set_permissions(std::fs::Permissions::from_mode(0o644))?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// The desktop entry that starts `velia`.
fn entry(velia: &Path) -> io::Result<String> {
    let exec = exec_argument(velia)?;
    Ok(format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=Velia\n\
         Exec={exec}\n\
         Icon={APP_ID}\n\
         NoDisplay=true\n\
         X-KDE-autostart-phase=2\n"
    ))
}

/// `path` as one argument of `Exec`, by the Desktop Entry Specification: in
/// double quotes when it holds a reserved character, with `"`, `` ` ``, `$`
/// and `\` escaped by a backslash and then the backslashes doubled again,
/// which the escape rule of strings asks of a value, and `%` as `%%`.
fn exec_argument(path: &Path) -> io::Result<String> {
    let invalid = |why: &str| io::Error::new(io::ErrorKind::InvalidInput, why.to_string());
    let text = path
        .to_str()
        .ok_or_else(|| invalid("the path of velia is not UTF-8"))?;
    if text.is_empty() || text.chars().any(char::is_control) {
        return Err(invalid(
            "the path of velia is empty or has a control character",
        ));
    }
    const RESERVED: &str = " \t\n\"'\\<>~|&;$*?#()`";
    let percent = text.replace('%', "%%");
    if !text.chars().any(|c| RESERVED.contains(c)) {
        return Ok(percent);
    }
    let mut quoted = String::with_capacity(percent.len() + 2);
    quoted.push('"');
    for c in percent.chars() {
        match c {
            '\\' => quoted.push_str("\\\\\\\\"),
            '"' | '`' | '$' => {
                quoted.push_str("\\\\");
                quoted.push(c);
            }
            _ => quoted.push(c),
        }
    }
    quoted.push('"');
    Ok(quoted)
}

/// At start: the file as the saved setting says, then again at each change
/// of `OpenWindowAtLogin`, in a task that waits on the settings.
pub(crate) fn start(daemon: &Arc<Daemon>) {
    let daemon = Arc::clone(daemon);
    let mut settings = daemon.settings();
    tokio::spawn(async move {
        let Some(config_home) = daemon.config.config_dir.parent().map(Path::to_path_buf) else {
            return;
        };
        let velia = match velia_path().await {
            Ok(velia) => velia,
            Err(e) => {
                tracing::warn!("no autostart file: {e}");
                return;
            }
        };
        let mut applied: Option<bool> = None;
        loop {
            let wanted = settings.borrow_and_update().open_window_at_login;
            if applied != Some(wanted) {
                applied = Some(wanted);
                let (home, program) = (config_home.clone(), velia.clone());
                let done = tokio::task::spawn_blocking(move || sync(&home, &program, wanted)).await;
                match done {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => tracing::warn!("cannot update the autostart file: {e}"),
                    Err(e) => tracing::warn!("cannot update the autostart file: {e}"),
                }
            }
            if settings.changed().await.is_err() {
                return;
            }
        }
    });
}

/// The `velia` that sits next to `velia-daemon`.
async fn velia_path() -> Result<PathBuf, String> {
    let exe = tokio::task::spawn_blocking(std::env::current_exe)
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("cannot find velia-daemon: {e}"))?;
    Ok(exe
        .parent()
        .ok_or("cannot find the folder of velia-daemon")?
        .join("velia"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exec_line(path: &str) -> String {
        entry(Path::new(path))
            .unwrap()
            .lines()
            .find_map(|line| line.strip_prefix("Exec=").map(str::to_string))
            .unwrap()
    }

    #[test]
    fn exec_with_spaces_is_quoted() {
        assert_eq!(exec_line("/usr/bin/velia"), "/usr/bin/velia");
        assert_eq!(exec_line("/opt/My Apps/velia"), "\"/opt/My Apps/velia\"");
        // `"`, backtick and `$` take one more backslash, doubled by the
        // string rule; a backslash takes four.
        assert_eq!(exec_line("/a b/\"x\""), "\"/a b/\\\\\"x\\\\\"\"");
        assert_eq!(exec_line("/a b/$HOME"), "\"/a b/\\\\$HOME\"");
        assert_eq!(exec_line("/a\\b"), "\"/a\\\\\\\\b\"");
        // A percent sign is not a field code.
        assert_eq!(exec_line("/100%/velia"), "/100%%/velia");
        assert_eq!(exec_line("/a b/100%"), "\"/a b/100%%\"");
        // A path that cannot be one line of the file.
        assert!(entry(Path::new("/a\nb")).is_err());
        assert!(entry(Path::new("")).is_err());
    }

    #[test]
    fn sync_writes_replaces_and_removes_only_its_file() {
        use std::os::unix::fs::PermissionsExt;
        let home = tempfile::tempdir().unwrap();
        let velia = Path::new("/usr/bin/velia");
        let folder = home.path().join("autostart");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("other.desktop"), "x").unwrap();

        sync(home.path(), velia, false).unwrap();
        assert!(!folder.join(FILE_NAME).exists());
        sync(home.path(), velia, true).unwrap();
        let file = folder.join(FILE_NAME);
        assert!(
            std::fs::read_to_string(&file)
                .unwrap()
                .contains("Exec=/usr/bin/velia\n")
        );
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o644
        );
        // Another program: replaced atomically, no temporary file left.
        sync(home.path(), Path::new("/opt/velia"), true).unwrap();
        assert!(
            std::fs::read_to_string(&file)
                .unwrap()
                .contains("Exec=/opt/velia\n")
        );
        let mut names: Vec<_> = std::fs::read_dir(&folder)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(names, [FILE_NAME, "other.desktop"]);
        sync(home.path(), velia, false).unwrap();
        sync(home.path(), velia, false).unwrap();
        assert!(!file.exists());
        assert_eq!(
            std::fs::read_to_string(folder.join("other.desktop")).unwrap(),
            "x"
        );
    }
}
