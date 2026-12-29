//! `SetSettings` waits up to 1 s for velia-helper to
//! have a change of the kill switch or split tunneling; when the wait runs
//! out, one warning names the keys. Its own test binary: it installs the
//! global subscriber.

mod common;

use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use tracing_subscriber::fmt::MakeWriter;
use velia_dbus::keys;
use velia_testkit::{EventLog, FakeConfig, FakeHelper, FakeProton};
use zbus::Variant;

/// Collects every log line in memory.
#[derive(Clone, Default)]
struct Buffer(Arc<Mutex<Vec<u8>>>);

impl Buffer {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

impl Write for Buffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Buffer {
    type Writer = Buffer;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_change_the_helper_did_not_take_in_time_is_logged() {
    let buffer = Buffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_writer(buffer.clone())
        .finish();
    tracing::subscriber::set_global_default(subscriber).expect("global subscriber");

    let fake = FakeProton::start(FakeConfig::default()).await;
    let helper = FakeHelper::new(EventLog::default());
    let t = TestDaemon::new(&fake)
        .helper(Arc::clone(&helper))
        .start()
        .await;
    // The protection has started: the waits apply from now on.
    tokio::time::sleep(Duration::from_millis(500)).await;
    helper.hold();
    let changes: HashMap<&str, Variant<'_>> =
        HashMap::from([(keys::KILL_SWITCH, Variant::from("standard"))]);
    t.proxy.set_settings(changes).await.unwrap();
    let text = buffer.text();
    helper.release();
    let line = text
        .lines()
        .find(|l| l.contains("WARN") && l.contains("velia-helper") && l.contains("1 s"))
        .unwrap_or_else(|| panic!("no warning about the wait:\n{text}"));
    assert!(line.contains(keys::KILL_SWITCH), "{line}");
}
