//! `LogExport`: saves the daemon's journal of the last 24 hours, without
//! personal data ([`crate::logs`]), where the user chose.

#[cxx_qt::bridge]
pub mod qobject {
    unsafe extern "C++" {
        include!("cxx-qt-lib/qstring.h");
        type QString = cxx_qt_lib::QString;
        include!("cxx-qt-lib/qurl.h");
        type QUrl = cxx_qt_lib::QUrl;
    }

    extern "RustQt" {
        #[qobject]
        #[qml_element]
        #[qml_singleton]
        #[qproperty(bool, busy, READ, NOTIFY = busy_changed)]
        type LogExport = super::LogExportRust;

        #[qsignal]
        #[cxx_name = "busyChanged"]
        fn busy_changed(self: Pin<&mut LogExport>);

        /// The export ended; `message` says why it failed.
        #[qsignal]
        fn finished(self: Pin<&mut LogExport>, ok: bool, message: QString);

        /// Writes the export to the local file `url`; nothing while one runs.
        #[qinvokable]
        #[cxx_name = "exportTo"]
        fn export_to(self: Pin<&mut LogExport>, url: &QUrl);
    }

    impl cxx_qt::Threading for LogExport {}
}

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::pin::Pin;

use cxx_qt::{CxxQtType, Threading};
use cxx_qt_lib::{QString, QUrl};

use super::core;
use crate::client::{SettingValue, runtime};
use crate::logs::{read_journal, scrub};

/// The most lines of the journal in an export.
const MAX_LINES: usize = 5000;

#[derive(Default)]
pub struct LogExportRust {
    busy: bool,
}

/// The journal: the daemon's, or in the QML tests the output of the shell
/// command in `VELIA_JOURNAL_COMMAND`.
fn journal() -> std::io::Result<String> {
    #[cfg(feature = "qml-tests")]
    if let Ok(command) = std::env::var("VELIA_JOURNAL_COMMAND") {
        let output = std::process::Command::new("sh")
            .args(["-c", &command])
            .output()?;
        return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
    }
    read_journal(MAX_LINES)
}

/// The journal, scrubbed, written to `path` (0600).
fn export(path: PathBuf, account: String, ssids: Vec<String>) -> Result<(), String> {
    let journal = journal().map_err(|e| format!("cannot read the log: {e}"))?;
    let text = scrub(&journal, &account, &ssids);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&path)
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    file.write_all(text.as_bytes())
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

impl qobject::LogExport {
    pub fn export_to(mut self: Pin<&mut Self>, url: &QUrl) {
        if self.busy {
            return;
        }
        let Some(path) = url.to_local_file().map(|p| PathBuf::from(p.to_string())) else {
            self.finished(false, QString::from("not a local file"));
            return;
        };
        let snapshot = core().snapshot();
        let mut ssids: Vec<String> = match snapshot.settings.get("TrustedNetworks") {
            Some(SettingValue::List(names)) => names.clone(),
            _ => Vec::new(),
        };
        ssids.extend(snapshot.wifi.map(|wifi| wifi.ssid));
        let account = snapshot.account_name;
        self.as_mut().rust_mut().busy = true;
        self.as_mut().busy_changed();
        let thread = self.qt_thread();
        runtime().spawn_blocking(move || {
            let result = export(path, account, ssids);
            let _ = thread.queue(move |mut export: Pin<&mut qobject::LogExport>| {
                export.as_mut().rust_mut().busy = false;
                export.as_mut().busy_changed();
                match result {
                    Ok(()) => export.finished(true, QString::default()),
                    Err(message) => export.finished(false, QString::from(message.as_str())),
                }
            });
        });
    }
}
