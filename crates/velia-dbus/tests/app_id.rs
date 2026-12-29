//! One rule for app ids, written twice: `velia_core::settings::AppId` reads
//! `settings.toml`, `velia_dbus::helper::AppId` guards the privilege
//! boundary. One list of cases keeps the two in step.

use velia_core::settings::AppId as SettingsAppId;
use velia_dbus::helper::AppId as HelperAppId;

fn cases() -> Vec<(String, bool)> {
    let fixed = [
        ("firefox", true),
        ("org.kde.konsole", true),
        ("org.mozilla.firefox", true),
        ("velia-split", true),
        ("a", true),
        ("7zip", true),
        ("A9_b-c.d", true),
        ("org.kde.dolphin_", true),
        ("x.", true),
        ("", false),
        (".", false),
        ("..", false),
        ("a..b", false),
        ("org.x/../y", false),
        ("../x", false),
        (".hidden", false),
        ("-x", false),
        ("_x", false),
        ("a b", false),
        ("a\nb", false),
        ("firefox\n", false),
        (" firefox", false),
        ("a/b", false),
        ("a\\b", false),
        ("é", false),
        ("velia0\"; flush ruleset", false),
        ("a;b", false),
        ("a\0b", false),
    ];
    let mut cases: Vec<(String, bool)> = fixed
        .iter()
        .map(|(id, valid)| (id.to_string(), *valid))
        .collect();
    cases.push(("a".repeat(255), true));
    cases.push(("a".repeat(256), false));
    cases
}

#[test]
fn app_id_rule_is_the_same_on_both_sides() {
    for (id, valid) in cases() {
        assert_eq!(id.parse::<HelperAppId>().is_ok(), valid, "helper {id:?}");
        assert_eq!(
            id.parse::<SettingsAppId>().is_ok(),
            valid,
            "settings {id:?}"
        );
        // settings.toml also takes the desktop file name.
        let desktop = format!("{id}.desktop");
        assert_eq!(
            desktop.parse::<SettingsAppId>().is_ok(),
            valid,
            "settings {desktop:?}"
        );
        if valid {
            assert_eq!(id.parse::<HelperAppId>().unwrap().as_str(), id);
            assert_eq!(desktop.parse::<SettingsAppId>().unwrap().as_str(), id);
        }
    }
}

#[test]
fn mode_strings_are_the_same_on_both_sides() {
    use velia_core::settings::{KillSwitchMode, SplitMode};
    use velia_dbus::helper::{KillSwitch, Split};

    for (core, helper) in [
        (KillSwitchMode::Off, KillSwitch::Off),
        (KillSwitchMode::Standard, KillSwitch::Standard),
        (KillSwitchMode::Advanced, KillSwitch::Advanced),
    ] {
        assert_eq!(core.as_str(), helper.as_str());
        assert_eq!(core.as_str().parse::<KillSwitch>().unwrap(), helper);
        assert_eq!(helper.as_str().parse::<KillSwitchMode>().unwrap(), core);
    }
    for (core, helper) in [
        (SplitMode::Off, Split::Off),
        (SplitMode::Exclude, Split::Exclude),
        (SplitMode::Include, Split::Include),
    ] {
        assert_eq!(core.as_str(), helper.as_str());
        assert_eq!(core.as_str().parse::<Split>().unwrap(), helper);
        assert_eq!(helper.as_str().parse::<SplitMode>().unwrap(), core);
    }
}
