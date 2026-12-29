//! Connection profiles behind `ListProfiles`, `SaveProfile` and
//! `DeleteProfile`, kept in `settings.toml`. Every file lives in a
//! temporary directory.

mod common;

use std::collections::HashMap;
use std::path::PathBuf;

use std::time::Duration;

use common::*;
use futures_util::StreamExt;
use velia_core::profiles::default_profiles;
use velia_core::settings::SettingsFile;
use velia_dbus::{Daemon1Proxy, DaemonError, keys, last_error};
use velia_testkit::{FakeConfig, FakeProton};
use zbus::{OwnedVariant, Variant};

type Input = HashMap<&'static str, Variant<'static>>;
type Dict = HashMap<String, OwnedVariant>;

async fn fake() -> FakeProton {
    FakeProton::start(FakeConfig {
        totp: None,
        ..FakeConfig::default()
    })
    .await
}

fn settings_path(t: &TestDaemon) -> PathBuf {
    t.daemon.config.config_dir.join("settings.toml")
}

/// The profiles in the file, by id and name.
fn file_profiles(t: &TestDaemon) -> Vec<(String, String)> {
    let text = std::fs::read_to_string(settings_path(t)).expect("settings.toml");
    let file = SettingsFile::parse(&text).expect("TOML");
    file.settings
        .profiles
        .expect("a profile list")
        .into_iter()
        .map(|p| (p.id, p.name))
        .collect()
}

fn text(dict: &Dict, key: &str) -> String {
    let value = dict
        .get(key)
        .unwrap_or_else(|| panic!("no {key} in {dict:?}"));
    String::try_from(value.clone()).unwrap_or_else(|e| panic!("{key} is not s: {e}"))
}

fn sub(dict: &Dict, key: &str) -> Dict {
    let value = dict
        .get(key)
        .unwrap_or_else(|| panic!("no {key} in {dict:?}"));
    Dict::try_from(value.clone()).unwrap_or_else(|e| panic!("{key} is not a{{sv}}: {e}"))
}

fn ids(profiles: &[Dict]) -> Vec<String> {
    profiles.iter().map(|p| text(p, keys::ID)).collect()
}

fn invalid_arguments<T: std::fmt::Debug>(result: Result<T, DaemonError>) -> String {
    match result {
        Err(DaemonError::InvalidArguments(message)) => message,
        other => panic!("expected InvalidArguments, got {other:?}"),
    }
}

fn named(name: &'static str) -> Input {
    Input::from([(keys::NAME, Variant::from(name))])
}

fn dict(pairs: Vec<(&'static str, Variant<'static>)>) -> Variant<'static> {
    Variant::from(pairs.into_iter().collect::<Input>())
}

#[tokio::test(flavor = "multi_thread")]
async fn six_default_profiles_are_listed() {
    let fake = fake().await;
    let t = TestDaemon::new(&fake).start().await;

    let profiles = t.proxy.list_profiles().await.unwrap();
    let defaults = default_profiles();
    assert_eq!(
        ids(&profiles),
        [
            "streaming",
            "gaming",
            "p2p",
            "max-security",
            "work-school",
            "random"
        ]
    );
    for (listed, default) in profiles.iter().zip(&defaults) {
        assert_eq!(listed.len(), 7, "{listed:?}");
        assert_eq!(text(listed, keys::NAME), default.name);
        assert_eq!(text(listed, keys::CATEGORY), default.category.as_str());
        assert_eq!(text(listed, keys::COLOR), "purple");
        assert!(sub(listed, keys::CONNECT_AND_GO).is_empty());
    }
    let target = |i: usize| sub(&profiles[i], keys::TARGET);
    let settings = |i: usize| sub(&profiles[i], keys::SETTINGS);
    assert_eq!(text(&target(0), keys::COUNTRY), "US");
    assert_eq!(target(0).len(), 1);
    assert!(settings(0).is_empty());
    assert_eq!(text(&target(1), keys::FEATURE), "p2p");
    assert!(bool::try_from(settings(1)[keys::MODERATE_NAT].clone()).unwrap());
    assert_eq!(settings(1).len(), 1);
    assert!(bool::try_from(settings(2)[keys::PORT_FORWARDING].clone()).unwrap());
    assert_eq!(text(&target(3), keys::FEATURE), "secure-core");
    assert!(target(4).is_empty(), "the fastest server");
    let work = settings(4);
    assert_eq!(text(&work, keys::PROTOCOL), "stealth");
    assert_eq!(u32::try_from(work[keys::NET_SHIELD].clone()).unwrap(), 1);
    assert_eq!(work.len(), 3);
    assert!(bool::try_from(target(5)[keys::RANDOM].clone()).unwrap());
    assert!(!settings_path(&t).exists(), "listing writes nothing");
}

#[tokio::test(flavor = "multi_thread")]
async fn save_new_profile_gets_an_id() {
    let fake = fake().await;
    let t = TestDaemon::new(&fake).start().await;
    let mut input = named("Home");
    input.insert(
        keys::TARGET,
        dict(vec![
            (keys::COUNTRY, Variant::from("NL")),
            (keys::CITY, Variant::from("Amsterdam")),
            (keys::FEATURE, Variant::from("p2p")),
        ]),
    );
    input.insert(
        keys::SETTINGS,
        dict(vec![
            (keys::NET_SHIELD, Variant::from(0_u32)),
            (keys::PROTOCOL, Variant::from("wireguard")),
        ]),
    );
    input.insert(
        keys::CONNECT_AND_GO,
        dict(vec![(keys::WEBSITE, Variant::from("https://example.org/"))]),
    );
    input.insert(keys::CATEGORY, Variant::from("gaming"));
    input.insert(keys::COLOR, Variant::from("green"));

    let id = t.proxy.save_profile(input).await.unwrap();

    let hex = id.strip_prefix("p-").unwrap_or_else(|| panic!("{id}"));
    assert_eq!(hex.len(), 16, "{id}");
    assert!(
        hex.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        "{id}"
    );
    let profiles = t.proxy.list_profiles().await.unwrap();
    assert_eq!(profiles.len(), 7);
    let saved = &profiles[6];
    assert_eq!(text(saved, keys::ID), id);
    assert_eq!(text(saved, keys::NAME), "Home");
    assert_eq!(text(saved, keys::CATEGORY), "gaming");
    assert_eq!(text(saved, keys::COLOR), "green");
    let target = sub(saved, keys::TARGET);
    assert_eq!(text(&target, keys::COUNTRY), "NL");
    assert_eq!(text(&target, keys::CITY), "Amsterdam");
    assert_eq!(text(&target, keys::FEATURE), "p2p");
    assert_eq!(target.len(), 3);
    let settings = sub(saved, keys::SETTINGS);
    assert_eq!(
        u32::try_from(settings[keys::NET_SHIELD].clone()).unwrap(),
        0
    );
    assert_eq!(text(&settings, keys::PROTOCOL), "wireguard");
    assert_eq!(settings.len(), 2);
    assert_eq!(
        text(&sub(saved, keys::CONNECT_AND_GO), keys::WEBSITE),
        "https://example.org/"
    );

    let in_file = file_profiles(&t);
    assert_eq!(in_file.len(), 7);
    assert_eq!(in_file[6], (id.clone(), "Home".to_string()));
    assert_eq!(in_file[0].0, "streaming");

    // A second one gets another id.
    let other = t.proxy.save_profile(named("Office")).await.unwrap();
    assert_ne!(other, id);
}

#[tokio::test(flavor = "multi_thread")]
async fn replace_profile() {
    let fake = fake().await;
    let t = TestDaemon::new(&fake).start().await;
    let mut input = named("Games");
    input.insert(keys::ID, Variant::from("gaming"));
    input.insert(keys::COLOR, Variant::from("red"));
    input.insert(
        keys::TARGET,
        dict(vec![(keys::COUNTRY, Variant::from("SE"))]),
    );

    assert_eq!(t.proxy.save_profile(input).await.unwrap(), "gaming");

    let profiles = t.proxy.list_profiles().await.unwrap();
    assert_eq!(
        ids(&profiles),
        [
            "streaming",
            "gaming",
            "p2p",
            "max-security",
            "work-school",
            "random"
        ]
    );
    let replaced = &profiles[1];
    assert_eq!(text(replaced, keys::NAME), "Games");
    assert_eq!(text(replaced, keys::COLOR), "red");
    assert_eq!(text(replaced, keys::CATEGORY), "speed");
    assert_eq!(text(&sub(replaced, keys::TARGET), keys::COUNTRY), "SE");
    assert!(sub(replaced, keys::SETTINGS).is_empty(), "replaced whole");
    assert_eq!(file_profiles(&t)[1], ("gaming".into(), "Games".into()));
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_id_is_refused() {
    let fake = fake().await;
    let t = TestDaemon::new(&fake).start().await;
    let mut input = named("Nope");
    input.insert(keys::ID, Variant::from("p-0000000000000000"));

    let message = invalid_arguments(t.proxy.save_profile(input).await);
    assert!(message.contains("p-0000000000000000"), "{message}");
    let message = invalid_arguments(t.proxy.delete_profile("nope").await);
    assert!(message.contains("nope"), "{message}");
    assert_eq!(t.proxy.list_profiles().await.unwrap().len(), 6);
    assert!(!settings_path(&t).exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn delete_profile() {
    let fake = fake().await;
    let t = TestDaemon::new(&fake).start().await;

    t.proxy.delete_profile("random").await.unwrap();

    let profiles = t.proxy.list_profiles().await.unwrap();
    assert_eq!(
        ids(&profiles),
        ["streaming", "gaming", "p2p", "max-security", "work-school"]
    );
    let in_file: Vec<String> = file_profiles(&t).into_iter().map(|(id, _)| id).collect();
    assert_eq!(in_file, ids(&profiles));
    invalid_arguments(t.proxy.delete_profile("random").await);
}

#[tokio::test(flavor = "multi_thread")]
async fn deleting_every_profile_leaves_an_empty_list() {
    let fake = fake().await;
    let t = TestDaemon::new(&fake).start().await;

    for profile in default_profiles() {
        t.proxy.delete_profile(&profile.id).await.unwrap();
    }

    assert!(t.proxy.list_profiles().await.unwrap().is_empty());
    let text = std::fs::read_to_string(settings_path(&t)).unwrap();
    assert!(text.contains("profiles = []"), "{text}");
    assert!(file_profiles(&t).is_empty());

    // A restart keeps the empty list, not the defaults.
    let config_dir = t.daemon.config.config_dir.clone();
    let again = TestDaemon::new(&fake)
        .config(|c| c.config_dir = config_dir)
        .start()
        .await;
    assert!(again.proxy.list_profiles().await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_profile_is_refused() {
    let fake = fake().await;
    let t = TestDaemon::new(&fake).start().await;
    let with = |key: &'static str, value: Variant<'static>| {
        let mut input = named("X");
        input.insert(key, value);
        input
    };
    let refused: Vec<Input> = vec![
        named(""),
        Input::new(),
        with(
            keys::CONNECT_AND_GO,
            dict(vec![(keys::WEBSITE, Variant::from("file:///etc/passwd"))]),
        ),
        with(
            keys::CONNECT_AND_GO,
            dict(vec![(keys::APPLICATION, Variant::from("../x.desktop"))]),
        ),
        with(
            keys::CONNECT_AND_GO,
            dict(vec![
                (keys::WEBSITE, Variant::from("https://example.org/")),
                (keys::APPLICATION, Variant::from("org.example.App.desktop")),
            ]),
        ),
        with("Icon", Variant::from("x")),
        with(keys::NAME, Variant::from(7_u32)),
        with(keys::CATEGORY, Variant::from("fast")),
        with(keys::COLOR, Variant::from("pink")),
        with(
            keys::TARGET,
            dict(vec![(keys::CITY, Variant::from("Zurich"))]),
        ),
        with(
            keys::TARGET,
            dict(vec![
                (keys::COUNTRY, Variant::from("CH")),
                (keys::SERVER, Variant::from("CH#1")),
            ]),
        ),
        with(
            keys::TARGET,
            dict(vec![
                (keys::COUNTRY, Variant::from("CH")),
                (keys::RANDOM, Variant::from(true)),
            ]),
        ),
        with(
            keys::TARGET,
            dict(vec![
                (keys::SERVER, Variant::from("CH#1")),
                (keys::FEATURE, Variant::from("p2p")),
            ]),
        ),
        with(
            keys::TARGET,
            dict(vec![(keys::FEATURE, Variant::from("fast"))]),
        ),
        with(
            keys::TARGET,
            dict(vec![(keys::COUNTRY, Variant::from("Swiss"))]),
        ),
        with(
            keys::TARGET,
            dict(vec![(keys::SERVER, Variant::from("CH"))]),
        ),
        with(
            keys::TARGET,
            dict(vec![(keys::PROFILE, Variant::from("p2p"))]),
        ),
        with(keys::TARGET, Variant::from("CH")),
        with(
            keys::SETTINGS,
            dict(vec![(keys::NET_SHIELD, Variant::from(5_u32))]),
        ),
        with(
            keys::SETTINGS,
            dict(vec![(keys::IPV6, Variant::from(true))]),
        ),
        with(
            keys::SETTINGS,
            dict(vec![(keys::PROTOCOL, Variant::from("ikev2"))]),
        ),
    ];
    for input in refused {
        let shown = format!("{input:?}");
        let message = invalid_arguments(t.proxy.save_profile(input).await);
        assert!(!message.is_empty(), "{shown}");
    }
    assert_eq!(t.proxy.list_profiles().await.unwrap().len(), 6);
    assert!(!settings_path(&t).exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn profile_limit_is_100() {
    let fake = fake().await;
    let t = TestDaemon::new(&fake).start().await;
    for _ in 0..94 {
        t.proxy.save_profile(named("More")).await.unwrap();
    }
    assert_eq!(t.proxy.list_profiles().await.unwrap().len(), 100);

    match t.proxy.save_profile(named("One too many")).await {
        Err(DaemonError::InvalidState(message)) => assert!(message.contains("100"), "{message}"),
        other => panic!("expected InvalidState, got {other:?}"),
    }
    // An invalid profile is invalid before the list is full.
    invalid_arguments(t.proxy.save_profile(named("")).await);
    assert_eq!(file_profiles(&t).len(), 100);

    // A replacement still fits, and so does a new one after a delete.
    let mut input = named("Streaming");
    input.insert(keys::ID, Variant::from("streaming"));
    t.proxy.save_profile(input).await.unwrap();
    t.proxy.delete_profile("random").await.unwrap();
    t.proxy.save_profile(named("Last")).await.unwrap();
    assert_eq!(file_profiles(&t).len(), 100);
}

#[tokio::test(flavor = "multi_thread")]
async fn save_profile_defaults_category_and_color() {
    let fake = fake().await;
    let t = TestDaemon::new(&fake).start().await;

    let id = t.proxy.save_profile(named("Plain")).await.unwrap();

    let profiles = t.proxy.list_profiles().await.unwrap();
    let saved = profiles.iter().find(|p| text(p, keys::ID) == id).unwrap();
    assert_eq!(text(saved, keys::CATEGORY), "speed");
    assert_eq!(text(saved, keys::COLOR), "purple");
    assert!(sub(saved, keys::TARGET).is_empty());
    assert!(sub(saved, keys::SETTINGS).is_empty());
    assert!(sub(saved, keys::CONNECT_AND_GO).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn listed_profile_saves_back_unchanged() {
    let fake = fake().await;
    let t = TestDaemon::new(&fake).start().await;

    for listed in t.proxy.list_profiles().await.unwrap() {
        let input: HashMap<&str, Variant<'_>> = listed
            .iter()
            .map(|(k, v)| (k.as_str(), Variant::from(v.clone())))
            .collect();
        t.proxy.save_profile(input).await.unwrap();
    }

    let saved = SettingsFile::parse(&std::fs::read_to_string(settings_path(&t)).unwrap())
        .unwrap()
        .settings
        .profiles
        .unwrap();
    assert_eq!(saved, default_profiles());
}

#[tokio::test(flavor = "multi_thread")]
async fn raw_profiles_are_kept_aside_when_replaced() {
    let fake = fake().await;
    let t = TestDaemon::new(&fake)
        .settings_file("profiles = \"oops\"\n")
        .start()
        .await;
    assert_eq!(t.proxy.list_profiles().await.unwrap().len(), 6);

    t.proxy.save_profile(named("Mine")).await.unwrap();

    assert_eq!(file_profiles(&t).len(), 7);
    let bad = t.daemon.config.config_dir.join("settings.toml.bad");
    assert_eq!(
        std::fs::read_to_string(&bad).unwrap(),
        "profiles = \"oops\"\n"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn deleted_profile_does_not_come_back() {
    let fake = fake().await;
    let written = "profiles = [{id = \"a\", name = \"A\"}, {id = \"a\", name = \"Twin\"}]\n";
    let t = TestDaemon::new(&fake).settings_file(written).start().await;
    assert_eq!(ids(&t.proxy.list_profiles().await.unwrap()), ["a"]);

    t.proxy.delete_profile("a").await.unwrap();

    let config_dir = t.daemon.config.config_dir.clone();
    let bad = config_dir.join("settings.toml.bad");
    assert_eq!(std::fs::read_to_string(&bad).unwrap(), written);
    let again = TestDaemon::new(&fake)
        .config(|c| c.config_dir = config_dir)
        .start()
        .await;
    assert!(again.proxy.list_profiles().await.unwrap().is_empty());
}

async fn next_signal<S: futures_util::Stream + Unpin>(signals: &mut S) -> S::Item {
    tokio::time::timeout(Duration::from_secs(5), signals.next())
        .await
        .expect("a signal within 5 s")
        .expect("signal stream open")
}

#[tokio::test(flavor = "multi_thread")]
async fn profiles_changed_reaches_another_client() {
    let fake = fake().await;
    let t = TestDaemon::new(&fake).start().await;
    let other = t.bus.connect().await.expect("second client connection");
    let watcher = Daemon1Proxy::new(&other).await.unwrap();
    let mut changes = watcher.receive_profiles_changed().await.unwrap();

    let id = t.proxy.save_profile(named("Mine")).await.unwrap();
    next_signal(&mut changes).await;
    // Once it arrives, the list has the change.
    assert!(ids(&watcher.list_profiles().await.unwrap()).contains(&id));

    t.proxy.delete_profile(&id).await.unwrap();
    next_signal(&mut changes).await;
    assert!(!ids(&watcher.list_profiles().await.unwrap()).contains(&id));

    // A refused change sends nothing.
    invalid_arguments(t.proxy.delete_profile(&id).await);
    let quiet = tokio::time::timeout(Duration::from_millis(300), changes.next()).await;
    assert!(quiet.is_err(), "no ProfilesChanged after a refused change");
}

#[tokio::test(flavor = "multi_thread")]
async fn hand_added_profile_survives_a_save() {
    let fake = fake().await;
    let t = TestDaemon::new(&fake).start().await;
    t.proxy.delete_profile("random").await.unwrap();
    let path = settings_path(&t);
    let mut text = std::fs::read_to_string(&path).unwrap();
    text.push_str("\n[[profiles]]\nid = \"by-hand\"\nname = \"By hand\"\n");
    std::fs::write(&path, text).unwrap();

    let id = t.proxy.save_profile(named("Saved")).await.unwrap();

    let in_file: Vec<String> = file_profiles(&t).into_iter().map(|(id, _)| id).collect();
    assert!(in_file.contains(&"by-hand".to_string()), "{in_file:?}");
    assert!(in_file.contains(&id), "{in_file:?}");
    assert!(!in_file.contains(&"random".to_string()), "{in_file:?}");
    let listed = ids(&t.proxy.list_profiles().await.unwrap());
    assert_eq!(listed, in_file);
}

#[tokio::test(flavor = "multi_thread")]
async fn hand_edit_with_unaccepted_profiles_is_kept_aside() {
    let fake = fake().await;
    let t = TestDaemon::new(&fake).start().await;
    t.proxy.delete_profile("random").await.unwrap();
    let path = settings_path(&t);
    let broken = "netshield = 0\nprofiles = \"oops\"\n";
    std::fs::write(&path, broken).unwrap();

    let id = t.proxy.save_profile(named("Saved")).await.unwrap();

    // The last good list, plus the change.
    let in_file: Vec<String> = file_profiles(&t).into_iter().map(|(id, _)| id).collect();
    assert_eq!(
        in_file,
        [
            "streaming",
            "gaming",
            "p2p",
            "max-security",
            "work-school",
            &id
        ]
    );
    let (code, message) = t.proxy.last_error().await.unwrap();
    assert_eq!(code, last_error::SETTINGS, "{message}");
    let bad = t.daemon.config.config_dir.join("settings.toml.bad");
    assert_eq!(std::fs::read_to_string(bad).unwrap(), broken);
}

/// The copies kept aside in the configuration folder, by name.
fn bad_copies(t: &TestDaemon) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(&t.daemon.config.config_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.starts_with("settings.toml.bad"))
        .collect();
    names.sort();
    names
}

/// Turns the only `[[profiles]]` of the file into `[profiles]`: TOML still,
/// but a `profiles` value that is not accepted.
fn break_the_profiles_by_hand(t: &TestDaemon) {
    let path = settings_path(t);
    let text = std::fs::read_to_string(&path).unwrap();
    assert_eq!(text.matches("[[profiles]]").count(), 1, "{text}");
    std::fs::write(&path, text.replace("[[profiles]]", "[profiles]")).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn broken_hand_edit_of_profiles_does_not_block_custom_ones() {
    let fake = fake().await;
    let t = TestDaemon::new(&fake).start().await;
    for profile in default_profiles() {
        t.proxy.delete_profile(&profile.id).await.unwrap();
    }
    let id = t.proxy.save_profile(named("Mine")).await.unwrap();

    // The replacement of a profile the daemon holds works on its version.
    break_the_profiles_by_hand(&t);
    let mut input = named("Mine again");
    input.insert(keys::ID, Variant::from(id.clone()));
    assert_eq!(t.proxy.save_profile(input).await.unwrap(), id);
    assert_eq!(file_profiles(&t), [(id.clone(), "Mine again".to_string())]);
    let (code, message) = t.proxy.last_error().await.unwrap();
    assert_eq!(code, last_error::SETTINGS, "{message}");
    assert_eq!(bad_copies(&t).len(), 1);

    // So does its delete.
    break_the_profiles_by_hand(&t);
    t.proxy.delete_profile(&id).await.unwrap();
    assert!(file_profiles(&t).is_empty());
    assert!(t.proxy.list_profiles().await.unwrap().is_empty());
    assert_eq!(bad_copies(&t).len(), 2);
    for name in bad_copies(&t) {
        let kept = std::fs::read_to_string(t.daemon.config.config_dir.join(&name)).unwrap();
        assert!(
            kept.contains("[profiles]") && !kept.contains("[[profiles]]"),
            "{name}: {kept}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn refused_change_takes_a_valid_hand_edit_in() {
    let fake = fake().await;
    let t = TestDaemon::new(&fake).start().await;
    let id = t.proxy.save_profile(named("Mine")).await.unwrap();
    let other = t.bus.connect().await.expect("second client connection");
    let watcher = Daemon1Proxy::new(&other).await.unwrap();
    let mut changes = watcher.receive_profiles_changed().await.unwrap();

    // By hand: the profile goes, and NetShield turns off.
    let path = settings_path(&t);
    let text = std::fs::read_to_string(&path).unwrap();
    let cut = text.rfind("[[profiles]]").unwrap();
    let edited = text[..cut].replace("netshield = 2", "netshield = 0");
    assert_ne!(edited, text[..cut], "{text}");
    std::fs::write(&path, &edited).unwrap();

    invalid_arguments(t.proxy.delete_profile(&id).await);

    // The clients see the file as it is.
    next_signal(&mut changes).await;
    let listed = ids(&t.proxy.list_profiles().await.unwrap());
    assert_eq!(
        listed,
        [
            "streaming",
            "gaming",
            "p2p",
            "max-security",
            "work-school",
            "random"
        ]
    );
    let settings = t.proxy.settings().await.unwrap();
    assert_eq!(
        u32::try_from(settings[keys::NET_SHIELD].clone()).unwrap(),
        0
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), edited);
    assert_eq!(
        t.proxy.last_error().await.unwrap(),
        (String::new(), String::new())
    );
    assert!(bad_copies(&t).is_empty());

    let mut input = named("Mine");
    input.insert(keys::ID, Variant::from(id));
    invalid_arguments(t.proxy.save_profile(input).await);
}
