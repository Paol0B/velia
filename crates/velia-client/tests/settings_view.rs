//! What a settings control shows.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use velia_client::client::{SettingValue, Snapshot};
use velia_client::settings_view::{
    KeyStatus, PAID_KEYS, PROTECTION_KEYS, Reason, Refusals, SETTLE_LIMIT, Settling, key_status,
    keys_in_flight,
};

fn text(value: &str) -> SettingValue {
    SettingValue::Text(value.to_string())
}

/// Logged in on a paid plan, the service ready, everything in effect.
fn snapshot() -> Snapshot {
    let mut snapshot = Snapshot {
        max_tier: 2,
        helper_state: "ready".into(),
        ..Snapshot::default()
    };
    for (key, value) in [
        ("KillSwitch", text("off")),
        ("AllowLan", SettingValue::Bool(true)),
        ("SplitTunneling", text("off")),
        ("SplitExcludeApps", SettingValue::List(Vec::new())),
        ("SplitExcludeIps", SettingValue::List(Vec::new())),
        ("SplitIncludeApps", SettingValue::List(Vec::new())),
        ("SplitIncludeIps", SettingValue::List(Vec::new())),
    ] {
        snapshot.settings.insert(key.into(), value.clone());
        snapshot.protection_applied.insert(key.into(), value);
    }
    for (key, value) in [
        ("Ipv6", SettingValue::Bool(true)),
        ("Protocol", text("smart")),
        ("AlternativeRouting", SettingValue::Bool(true)),
        ("NetShield", SettingValue::Uint(2)),
    ] {
        snapshot.settings.insert(key.into(), value);
    }
    snapshot
}

fn none() -> BTreeSet<String> {
    BTreeSet::new()
}

#[test]
fn saved_is_not_in_effect_until_applied() {
    let mut s = snapshot();
    s.settings.insert("KillSwitch".into(), text("standard"));
    // Answered, on its way to the service: applying.
    let mut settling = Settling::default();
    let now = Instant::now();
    settling.answered(&BTreeSet::from(["KillSwitch".to_string()]), now);
    let on_its_way = settling.keys(&s, now);
    assert_eq!(
        key_status("KillSwitch", &s, &on_its_way),
        KeyStatus::Applying
    );
    s.protection_applied
        .insert("KillSwitch".into(), text("standard"));
    assert_eq!(key_status("KillSwitch", &s, &none()), KeyStatus::InEffect);
    // Once applied the wait is over.
    assert!(settling.keys(&s, now).is_empty());
}

#[test]
fn nothing_on_its_way_is_not_applied() {
    // After an administrator's --recover: saved advanced, nothing in the
    // kernel, the service ready, no call: not in effect, never "applying".
    let mut s = snapshot();
    s.settings.insert("KillSwitch".into(), text("advanced"));
    assert_eq!(
        key_status("KillSwitch", &s, &none()),
        KeyStatus::NotInEffect(Reason::NotApplied)
    );
    // A wait that ran out says the same.
    let mut settling = Settling::default();
    let then = Instant::now();
    settling.answered(&BTreeSet::from(["KillSwitch".to_string()]), then);
    let later = then + SETTLE_LIMIT + Duration::from_secs(1);
    let on_its_way = settling.keys(&s, later);
    assert!(on_its_way.is_empty());
    assert_eq!(
        key_status("KillSwitch", &s, &on_its_way),
        KeyStatus::NotInEffect(Reason::NotApplied)
    );
    // A refusal ends the wait at once and shows its reason.
    settling.answered(&BTreeSet::from(["KillSwitch".to_string()]), then);
    s.helper_state = "not-authorized".into();
    assert!(settling.keys(&s, then).is_empty());
    // A failed change has nothing on its way.
    s.helper_state = "ready".into();
    settling.answered(&BTreeSet::from(["KillSwitch".to_string()]), then);
    settling.forget(&BTreeSet::from(["KillSwitch".to_string()]));
    assert!(settling.keys(&s, then).is_empty());
    // A key that is not a protection never waits.
    settling.answered(&BTreeSet::from(["Ipv6".to_string()]), then);
    assert!(settling.keys(&s, then).is_empty());
}

#[test]
fn standard_is_in_effect_while_nothing_is_engaged() {
    // After --recover or a lost apply: nothing of Velia in the kernel.
    let mut s = snapshot();
    s.settings.insert("KillSwitch".into(), text("standard"));
    s.settings
        .insert("AllowLan".into(), SettingValue::Bool(false));
    s.settings.insert("SplitTunneling".into(), text("exclude"));
    s.settings.insert(
        "SplitExcludeIps".into(),
        SettingValue::List(vec!["10.0.0.0/8".into()]),
    );
    for state in ["", "disconnected", "disconnecting"] {
        s.connection_state = state.into();
        for key in PROTECTION_KEYS {
            assert_eq!(
                key_status(key, &s, &none()),
                KeyStatus::InEffect,
                "{key} {state}"
            );
        }
    }
    // Engaged, or still blocking after a drop: the kernel should hold it.
    for (state, active) in [
        ("connecting", false),
        ("connected", false),
        ("reconnecting", false),
        ("disconnected", true),
    ] {
        s.connection_state = state.into();
        s.kill_switch_active = active;
        for key in [
            "KillSwitch",
            "AllowLan",
            "SplitTunneling",
            "SplitExcludeIps",
        ] {
            assert_eq!(
                key_status(key, &s, &none()),
                KeyStatus::NotInEffect(Reason::NotApplied),
                "{key} {state} {active}"
            );
        }
    }
    // Advanced blocks always: its absence shows while disconnected.
    s.connection_state = "disconnected".into();
    s.kill_switch_active = false;
    s.settings.insert("KillSwitch".into(), text("advanced"));
    for key in ["KillSwitch", "AllowLan"] {
        assert_eq!(
            key_status(key, &s, &none()),
            KeyStatus::NotInEffect(Reason::NotApplied),
            "{key}"
        );
    }
    assert_eq!(
        key_status("SplitTunneling", &s, &none()),
        KeyStatus::InEffect
    );
    // Without a kill switch, allow LAN has nothing to hold.
    s.settings.insert("KillSwitch".into(), text("off"));
    assert_eq!(key_status("AllowLan", &s, &none()), KeyStatus::InEffect);
    // A kill switch turned off that the kernel still holds is not in effect.
    s.protection_applied
        .insert("KillSwitch".into(), text("advanced"));
    assert_eq!(
        key_status("KillSwitch", &s, &none()),
        KeyStatus::NotInEffect(Reason::NotApplied)
    );
}

#[test]
fn refusal_shows_not_in_effect() {
    let mut s = snapshot();
    s.settings.insert("KillSwitch".into(), text("standard"));
    for (state, reason) in [
        ("not-authorized", Reason::NotAuthorized),
        ("unavailable", Reason::HelperMissing),
        ("failed", Reason::HelperFailed),
    ] {
        s.helper_state = state.into();
        assert_eq!(
            key_status("KillSwitch", &s, &none()),
            KeyStatus::NotInEffect(reason),
            "{state}"
        );
    }
    // A key the service holds stays in effect whatever the service does now.
    assert_eq!(key_status("AllowLan", &s, &none()), KeyStatus::InEffect);
}

#[test]
fn in_flight_is_applying() {
    let s = snapshot();
    let busy = ["SetSettings:AllowLan".to_string(), "Connect".to_string()];
    let flying = keys_in_flight(&busy, &s);
    assert_eq!(flying, BTreeSet::from(["AllowLan".to_string()]));
    assert_eq!(key_status("AllowLan", &s, &flying), KeyStatus::Applying);
    assert_eq!(key_status("KillSwitch", &s, &flying), KeyStatus::InEffect);
    // Disabling the kill switch is a change of the kill switch.
    let flying = keys_in_flight(&["DisableKillSwitch".to_string()], &s);
    assert_eq!(key_status("KillSwitch", &s, &flying), KeyStatus::Applying);
    // A reset changes every key.
    let flying = keys_in_flight(&["ResetSettings".to_string()], &s);
    assert_eq!(key_status("Protocol", &s, &flying), KeyStatus::Applying);
    assert_eq!(key_status("AllowLan", &s, &flying), KeyStatus::Applying);
}

#[test]
fn pending_keys_need_reconnect() {
    let mut s = snapshot();
    s.settings.insert("Ipv6".into(), SettingValue::Bool(false));
    s.pending_settings = vec!["Ipv6".into()];
    assert_eq!(key_status("Ipv6", &s, &none()), KeyStatus::PendingReconnect);
    assert_eq!(key_status("Protocol", &s, &none()), KeyStatus::InEffect);
    // While the call is in flight it is applying, not pending.
    let flying = BTreeSet::from(["Ipv6".to_string()]);
    assert_eq!(key_status("Ipv6", &s, &flying), KeyStatus::Applying);
}

#[test]
fn free_plan_locks_paid_keys() {
    let mut s = snapshot();
    s.max_tier = 0;
    assert_eq!(PAID_KEYS.len(), 11);
    for key in PAID_KEYS {
        assert_eq!(key_status(key, &s, &none()), KeyStatus::Locked, "{key}");
    }
    for key in [
        "KillSwitch",
        "AllowLan",
        "Ipv6",
        "Protocol",
        "AlternativeRouting",
    ] {
        assert_ne!(key_status(key, &s, &none()), KeyStatus::Locked, "{key}");
    }
}

#[test]
fn unknown_plan_locks_nothing() {
    let mut s = snapshot();
    s.max_tier = -1;
    for key in PAID_KEYS.iter().chain(PROTECTION_KEYS.iter()) {
        assert_ne!(key_status(key, &s, &none()), KeyStatus::Locked, "{key}");
    }
}

#[test]
fn alternative_routing_in_effect_after_reply() {
    let mut s = snapshot();
    let flying = BTreeSet::from(["AlternativeRouting".to_string()]);
    assert_eq!(
        key_status("AlternativeRouting", &s, &flying),
        KeyStatus::Applying
    );
    s.settings
        .insert("AlternativeRouting".into(), SettingValue::Bool(false));
    assert_eq!(
        key_status("AlternativeRouting", &s, &none()),
        KeyStatus::InEffect
    );
}

#[test]
fn refusal_is_kept_per_key_until_the_next_change() {
    let mut refusals = Refusals::default();
    let kill_switch = BTreeSet::from(["KillSwitch".to_string()]);
    let lan = BTreeSet::from(["AllowLan".to_string()]);
    let snapshot = Snapshot::default();
    let now = Instant::now();
    refusals.started(&kill_switch);
    refusals.finished(
        &kill_switch,
        "DisableKillSwitch",
        Some(("NotAuthorized", "polkit said no")),
        &snapshot,
        now,
    );
    refusals.finished(&lan, "SetSettings", None, &snapshot, now);
    let refusal = refusals.all().get("KillSwitch").expect("the refusal");
    assert_eq!(
        (
            refusal.name.as_str(),
            refusal.message.as_str(),
            refusal.call.as_str()
        ),
        ("NotAuthorized", "polkit said no", "DisableKillSwitch")
    );
    assert_eq!(refusals.all().len(), 1);
    // Another key's change leaves it; a new change of the key clears it.
    refusals.started(&lan);
    assert_eq!(refusals.all().len(), 1);
    refusals.started(&kill_switch);
    assert!(refusals.all().is_empty());
}
