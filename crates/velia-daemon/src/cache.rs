//! The server list on disk: the raw body of `GET /vpn/v1/logicals` and its
//! `Last-Modified`, and the state of "Cambia server" (`change-server.json`),
//! in `Config::cache_dir`. Every function does blocking I/O: call them from
//! `spawn_blocking`.

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use velia_core::change_server::ChangeServerState;

const LOGICALS_FILE: &str = "logicals.json";
const LAST_MODIFIED_FILE: &str = "logicals.last-modified";
const CHANGE_SERVER_FILE: &str = "change-server.json";

/// What the cache holds.
pub(crate) struct Cached {
    pub body: Vec<u8>,
    pub last_modified: Option<String>,
}

pub(crate) struct Cache {
    dir: PathBuf,
}

impl Cache {
    pub(crate) fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
        }
    }

    fn logicals(&self) -> PathBuf {
        self.dir.join(LOGICALS_FILE)
    }

    fn last_modified(&self) -> PathBuf {
        self.dir.join(LAST_MODIFIED_FILE)
    }

    fn change_server(&self) -> PathBuf {
        self.dir.join(CHANGE_SERVER_FILE)
    }

    /// The cached list, or `None` when there is none or it cannot be read.
    pub(crate) fn read(&self) -> Option<Cached> {
        let body = match fs::read(self.logicals()) {
            Ok(body) => body,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
            Err(e) => {
                tracing::warn!("cannot read the server list cache: {e}");
                return None;
            }
        };
        let last_modified = fs::read_to_string(self.last_modified())
            .ok()
            .map(|text| text.trim().to_owned())
            .filter(|text| !text.is_empty());
        Some(Cached {
            body,
            last_modified,
        })
    }

    /// Replaces the cache: each file is written to a temporary one, mode
    /// 0600, and renamed over the old one.
    pub(crate) fn write(&self, body: &[u8], last_modified: Option<&str>) -> io::Result<()> {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.dir)?;
        write_atomically(&self.logicals(), body)?;
        match last_modified {
            Some(value) => write_atomically(&self.last_modified(), value.as_bytes()),
            None => remove(&self.last_modified()),
        }
    }

    /// The state of "Cambia server", or `None` when there is none or it
    /// cannot be read.
    pub(crate) fn read_change_server(&self) -> Option<ChangeServerState> {
        let text = match fs::read(self.change_server()) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
            Err(e) => {
                tracing::warn!("cannot read the change server state: {e}");
                return None;
            }
        };
        match serde_json::from_slice(&text) {
            Ok(state) => Some(state),
            Err(e) => {
                tracing::warn!("the change server state is not valid and is ignored: {e}");
                None
            }
        }
    }

    /// Replaces the state of "Cambia server", atomically, mode 0600.
    pub(crate) fn write_change_server(&self, state: &ChangeServerState) -> io::Result<()> {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.dir)?;
        let text = serde_json::to_vec(state).map_err(io::Error::other)?;
        write_atomically(&self.change_server(), &text)
    }

    /// `cities-<language>.json`.
    fn city_names(&self, language: &str) -> PathBuf {
        self.dir.join(format!("cities-{language}.json"))
    }

    /// The names of the cities in `language` and when they were written;
    /// `None` without a file. The names do not belong to a session: a
    /// logout leaves them.
    pub(crate) fn read_city_names(&self, language: &str) -> Option<(Vec<u8>, SystemTime)> {
        let path = self.city_names(language);
        let written = fs::metadata(&path).and_then(|m| m.modified()).ok()?;
        match fs::read(&path) {
            Ok(body) => Some((body, written)),
            Err(e) => {
                tracing::warn!("cannot read the cache of the city names: {e}");
                None
            }
        }
    }

    /// Replaces the names of the cities in `language`, atomically, mode
    /// 0600.
    pub(crate) fn write_city_names(&self, language: &str, body: &[u8]) -> io::Result<()> {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.dir)?;
        write_atomically(&self.city_names(language), body)
    }

    /// Deletes the files of the server list.
    pub(crate) fn clear_list(&self) -> io::Result<()> {
        let logicals = remove(&self.logicals());
        let last_modified = remove(&self.last_modified());
        logicals.and(last_modified)
    }

    /// Deletes every file: the end of a session.
    pub(crate) fn clear(&self) -> io::Result<()> {
        let list = self.clear_list();
        let change_server = remove(&self.change_server());
        list.and(change_server)
    }
}

fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Replaces `path` with `contents`, mode 0600: a temporary file, synced,
/// renamed over it, then its folder synced, so that after a power loss the
/// file is the new one, never the old one or a partial one. Once the rename
/// is done, a folder that cannot be synced is only logged: the new file is in
/// place.
pub(crate) fn write_atomically(path: &Path, contents: &[u8]) -> io::Result<()> {
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".tmp");
    let temporary = PathBuf::from(temporary);
    let written = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(contents)?;
        file.sync_all()?;
        fs::rename(&temporary, path)
    })();
    if written.is_err() {
        let _ = fs::remove_file(&temporary);
        return written;
    }
    // The new file is in place: the write is done, and a caller that
    // reported it as failed would no longer match what is on disk.
    if let Err(e) = sync_folder_of(path) {
        // The file name only: the full path holds the user name.
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        tracing::warn!("{name} was written, but its folder could not be synced: {e}");
    }
    Ok(())
}

/// Puts the entries of `path`'s folder on disk: a rename, a new file or a
/// removal lasts through a power loss only once its folder is synced.
pub(crate) fn sync_folder_of(path: &Path) -> io::Result<()> {
    let folder = match path.parent() {
        Some(folder) if !folder.as_os_str().is_empty() => folder,
        _ => Path::new("."),
    };
    fs::File::open(folder)?.sync_all()
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn write_read_clear() {
        let dir = tempfile::tempdir().unwrap();
        let cache = Cache::new(&dir.path().join("velia"));
        assert!(cache.read().is_none());

        cache
            .write(b"{}", Some("Sat, 07 Nov 2026 10:00:00 GMT"))
            .unwrap();
        let cached = cache.read().unwrap();
        assert_eq!(cached.body, b"{}");
        assert_eq!(
            cached.last_modified.as_deref(),
            Some("Sat, 07 Nov 2026 10:00:00 GMT")
        );
        for file in [LOGICALS_FILE, LAST_MODIFIED_FILE] {
            let mode = fs::metadata(dir.path().join("velia").join(file))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{file}");
        }

        cache.write(b"[]", None).unwrap();
        let cached = cache.read().unwrap();
        assert_eq!(cached.body, b"[]");
        assert!(cached.last_modified.is_none());

        cache.clear().unwrap();
        assert!(cache.read().is_none());
        cache.clear().unwrap();
    }

    #[test]
    fn change_server_state_is_private_and_cleared_with_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let cache = Cache::new(&dir.path().join("velia"));
        assert!(cache.read_change_server().is_none());

        let state = ChangeServerState {
            attempts: 2,
            last_attempt: Some(1_700_000_000),
        };
        cache.write_change_server(&state).unwrap();
        assert_eq!(cache.read_change_server(), Some(state));
        let path = dir.path().join("velia").join(CHANGE_SERVER_FILE);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // The list alone leaves it.
        cache.clear_list().unwrap();
        assert!(cache.read_change_server().is_some());
        cache.clear().unwrap();
        assert!(cache.read_change_server().is_none());

        fs::write(&path, b"not json").unwrap();
        assert!(cache.read_change_server().is_none());
    }

    #[test]
    fn the_folder_of_a_file_is_synced() {
        let dir = tempfile::tempdir().unwrap();
        sync_folder_of(&dir.path().join("settings.toml")).unwrap();
        // A bare name: the current folder.
        sync_folder_of(Path::new("settings.toml")).unwrap();
        let missing = sync_folder_of(&dir.path().join("missing/settings.toml"));
        assert_eq!(missing.unwrap_err().kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn a_write_renamed_in_place_is_done_even_if_its_folder_cannot_be_synced() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("velia");
        fs::create_dir(&folder).unwrap();
        let path = folder.join("settings.toml");
        fs::write(&path, b"old").unwrap();
        // Write and search, no read: the rename works, opening the folder
        // to sync it does not.
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o300)).unwrap();
        assert!(sync_folder_of(&path).is_err(), "the folder can be opened");
        let written = write_atomically(&path, b"new");
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).unwrap();
        written.unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"new");
        assert!(!folder.join("settings.toml.tmp").exists());
    }
}
