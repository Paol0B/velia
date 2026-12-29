//! The daemon's translatable texts: the language from the
//! environment, English without a catalogue, and a catalogue that reaches
//! the tray.

mod common;

use std::collections::HashMap;
use std::ffi::OsString;
use std::path::Path;

use common::fake_desktop::{FakeWatcher, item_name, wait_for_owner};
use common::*;
use velia_core::i18n::Catalog;
use velia_daemon::{Config, catalog_for, init_catalog};
use velia_testkit::{FakeConfig, FakeProton, PrivateBus};
use zbus::fdo::PropertiesProxy;
use zbus::names::InterfaceName;

/// The catalogue is one for the whole process: a test that sets it runs
/// alone.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn config_for(vars: &[(&str, &str)]) -> Config {
    let vars: HashMap<String, OsString> = [("USER", "tester"), ("HOME", "/home/tester")]
        .into_iter()
        .chain(vars.iter().copied())
        .map(|(key, value)| (key.to_string(), OsString::from(value)))
        .collect();
    Config::from_vars(|name| vars.get(name).cloned()).expect("a configuration")
}

#[test]
fn daemon_language_from_environment() {
    let italian = config_for(&[("LANG", "it_IT.UTF-8")]);
    assert_eq!(italian.language, "it-IT");
    assert!(italian.catalog);
    assert!(catalog_for(&italian).is_some());
    assert_eq!(
        italian.iso_codes.as_ref().and_then(|iso| iso.mo.as_deref()),
        Some(Path::new("/usr/share/locale/it/LC_MESSAGES/iso_3166-1.mo"))
    );
    // LANGUAGE comes first and its first entry counts.
    assert!(
        catalog_for(&config_for(&[
            ("LANGUAGE", "it:en"),
            ("LANG", "en_US.UTF-8")
        ]))
        .is_some()
    );
    assert!(catalog_for(&config_for(&[("LANGUAGE", "en:it"), ("LANG", "it_IT")])).is_none());
    // English, no language, and a language without a catalogue.
    for vars in [&[][..], &[("LANG", "C.UTF-8")], &[("LANG", "de_DE.UTF-8")]] {
        let config = config_for(vars);
        assert!(catalog_for(&config).is_none(), "{vars:?}");
        assert!(
            config
                .iso_codes
                .is_some_and(|iso| iso.mo.is_none() || config.language != "en")
        );
    }
    // The configuration of the tests is English and has nothing on.
    let dir = tempfile::TempDir::new().unwrap();
    let tests = Config::for_tests(dir.path());
    assert_eq!((tests.language.as_str(), tests.catalog), ("en", false));
    assert!(!tests.autostart);
    assert!(tests.runtime_dir.is_none() && tests.iso_codes.is_none());
}

async fn tooltip_of(bus: PrivateBus, fake: &FakeProton) -> (TestDaemon, String) {
    let t = TestDaemon::new(fake)
        .bus(bus)
        .config(|c| c.tray = true)
        .start()
        .await;
    let client = t.bus.connect().await.unwrap();
    wait_for_owner(&client, &item_name(), true).await;
    let properties = PropertiesProxy::builder(&client)
        .destination(item_name())
        .path("/StatusNotifierItem")
        .build()
        .await
        .unwrap();
    let value = properties
        .get(
            InterfaceName::try_from("org.kde.StatusNotifierItem").unwrap(),
            "ToolTip",
        )
        .await
        .unwrap();
    let (_icon, _pixmaps, _title, text) =
        <(String, Vec<(i32, i32, Vec<u8>)>, String, String)>::try_from(value).unwrap();
    (t, text)
}

#[tokio::test(flavor = "multi_thread")]
async fn no_catalog_is_english() {
    let _alone = ONE_AT_A_TIME.lock().await;
    init_catalog(None);
    let fake = FakeProton::start(FakeConfig::default()).await;
    let bus = PrivateBus::start().unwrap();
    let _watcher = FakeWatcher::start(&bus).await;
    let (_t, text) = tooltip_of(bus, &fake).await;
    assert_eq!(text, "Velia: signed out");
}

#[tokio::test(flavor = "multi_thread")]
async fn test_catalog_translates_tray() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let catalog = Catalog::parse(&mo_bytes(&[(
        "Velia: signed out",
        "Velia: sessione chiusa",
    )]))
    .expect("the test catalogue");
    init_catalog(Some(catalog));
    let fake = FakeProton::start(FakeConfig::default()).await;
    let bus = PrivateBus::start().unwrap();
    let _watcher = FakeWatcher::start(&bus).await;
    let (_t, text) = tooltip_of(bus, &fake).await;
    init_catalog(None);
    assert_eq!(text, "Velia: sessione chiusa");
}

#[tokio::test(flavor = "multi_thread")]
async fn arguments_and_plurals() {
    let _alone = ONE_AT_A_TIME.lock().await;
    init_catalog(None);
    assert_eq!(velia_daemon::t!("Connected to %1."), "Connected to %1.");
    assert_eq!(
        velia_daemon::t!("Connected to %1.", "CH#1"),
        "Connected to CH#1."
    );
    assert_eq!(velia_daemon::tn!("%1 server", "%1 servers", 1), "1 server");
    assert_eq!(velia_daemon::tn!("%1 server", "%1 servers", 3), "3 servers");
    assert_eq!(
        velia_daemon::tn!("%1 of %2 server", "%1 of %2 servers", 2, "five"),
        "2 of five servers"
    );
    let catalog = Catalog::parse(&mo_bytes(&[
        ("Connected to %1.", "Connesso a %1."),
        ("%1 server\0%1 servers", "%1 server\0%1 server (più)"),
    ]))
    .expect("the test catalogue");
    init_catalog(Some(catalog));
    let told = (
        velia_daemon::t!("Connected to %1.", "CH#1"),
        velia_daemon::tn!("%1 server", "%1 servers", 1),
        velia_daemon::tn!("%1 server", "%1 servers", 2),
    );
    init_catalog(None);
    assert_eq!(told.0, "Connesso a CH#1.");
    assert_eq!(told.1, "1 server");
    assert_eq!(told.2, "2 server (più)");
}
