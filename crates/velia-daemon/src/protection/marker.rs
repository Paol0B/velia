//! `engaged.json` in `$XDG_STATE_HOME/velia/`: the connection the
//! user wants, so that a restart finds it. Written atomically, mode 0600 in
//! a 0700 folder, with the folder synced, before `tunnel.up` and after a
//! successful engagement; removed only after the release.

use std::fs::{self, DirBuilder};
use std::io::{self, Read};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::cache::{sync_folder_of, write_atomically};

pub(crate) const FILE_NAME: &str = "engaged.json";

/// The longest marker read; a real one is a few dozen bytes.
const MAX_SIZE: u64 = 4096;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EngagedMarker {
    /// The logical server, such as `CH#1`.
    pub server: String,
    /// `smart`, `wireguard` or `stealth`.
    pub protocol: String,
}

/// What the start finds.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Found {
    None,
    Marker(EngagedMarker),
    /// There, but unreadable: it counts as present with an unknown server.
    Corrupt,
}

pub(crate) fn path(state_dir: &Path) -> PathBuf {
    state_dir.join(FILE_NAME)
}

pub(crate) async fn read(path: PathBuf) -> Found {
    blocking(move || read_now(&path))
        .await
        .unwrap_or(Found::Corrupt)
}

fn read_now(path: &Path) -> io::Result<Found> {
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Found::None),
        // There, maybe: kept as a marker, as the safe reading.
        Err(_) => return Ok(Found::Corrupt),
    };
    let mut bytes = Vec::new();
    if file.take(MAX_SIZE + 1).read_to_end(&mut bytes).is_err() || bytes.len() as u64 > MAX_SIZE {
        return Ok(Found::Corrupt);
    }
    Ok(match serde_json::from_slice::<EngagedMarker>(&bytes) {
        Ok(marker) if !marker.server.is_empty() => Found::Marker(marker),
        _ => Found::Corrupt,
    })
}

pub(crate) async fn write(path: PathBuf, marker: EngagedMarker) -> io::Result<()> {
    blocking(move || {
        let dir = path.parent().unwrap_or(Path::new("."));
        DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        let text = serde_json::to_vec(&marker).map_err(io::Error::other)?;
        write_atomically(&path, &text)
    })
    .await
}

pub(crate) async fn remove(path: PathBuf) {
    let removed = blocking(move || match fs::remove_file(&path) {
        Ok(()) => sync_folder_of(&path),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    })
    .await;
    if let Err(e) = removed {
        tracing::warn!("cannot remove {FILE_NAME}: {e}");
    }
}

pub(crate) async fn exists(path: PathBuf) -> bool {
    blocking(move || Ok(path.try_exists().unwrap_or(true)))
        .await
        .unwrap_or(true)
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .unwrap_or_else(|e| Err(io::Error::other(e)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn round_trip_and_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let path = path(&dir.path().join("velia"));
        assert_eq!(read(path.clone()).await, Found::None);
        let marker = EngagedMarker {
            server: "CH#1".into(),
            protocol: "smart".into(),
        };
        write(path.clone(), marker.clone()).await.unwrap();
        assert_eq!(read(path.clone()).await, Found::Marker(marker));
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let dir_mode = fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        for bad in ["{not json", "{}", r#"{"server":"","protocol":"smart"}"#] {
            fs::write(&path, bad).unwrap();
            assert_eq!(read(path.clone()).await, Found::Corrupt, "{bad}");
        }
        fs::write(&path, vec![b' '; 5000]).unwrap();
        assert_eq!(read(path.clone()).await, Found::Corrupt);
        remove(path.clone()).await;
        assert!(!exists(path.clone()).await);
        remove(path).await;
    }
}
