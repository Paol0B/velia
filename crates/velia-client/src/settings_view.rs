//! What a settings control shows: the value is always the one of
//! `Settings`; this says whether that value is in effect.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use crate::client::{SettingValue, Snapshot};

/// The state of one key of `Settings`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyStatus {
    InEffect,
    /// A call that changes it is in flight, or `velia-helper` has not
    /// taken the saved value yet.
    Applying,
    /// Saved; it applies from the next connection.
    PendingReconnect,
    /// Saved, but `velia-helper` refused it or is missing.
    NotInEffect(Reason),
    /// The plan does not include it.
    Locked,
}

/// Why a saved protection is not in effect, from `HelperState`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// `unavailable`.
    HelperMissing,
    /// `failed`.
    HelperFailed,
    /// `not-authorized`.
    NotAuthorized,
    /// The service is ready, but nothing of this value is in the kernel
    /// while it should be, and no change is on its way (an administrator's
    /// `--recover`, a lost apply): sending the same value again applies it.
    /// The standard kill switch and split tunneling hold nothing while
    /// nothing is engaged: they are in effect then.
    NotApplied,
}

/// The keys of `ProtectionApplied`: in effect only once `velia-helper`
/// holds the saved value.
pub const PROTECTION_KEYS: [&str; 7] = [
    "KillSwitch",
    "AllowLan",
    "SplitTunneling",
    "SplitExcludeApps",
    "SplitExcludeIps",
    "SplitIncludeApps",
    "SplitIncludeIps",
];

/// The keys the free plan does not include.
pub const PAID_KEYS: [&str; 11] = [
    "NetShield",
    "VpnAccelerator",
    "ModerateNat",
    "PortForwarding",
    "CustomDns",
    "SplitTunneling",
    "SplitExcludeApps",
    "SplitExcludeIps",
    "SplitIncludeApps",
    "SplitIncludeIps",
    "DefaultConnection",
];

fn reason(helper_state: &str) -> Option<Reason> {
    match helper_state {
        "unavailable" => Some(Reason::HelperMissing),
        "failed" => Some(Reason::HelperFailed),
        "not-authorized" => Some(Reason::NotAuthorized),
        _ => None,
    }
}

/// The state of `key`, with `in_flight` the keys a call is changing
/// ([`keys_in_flight`]) or whose change is still on its way to the service
/// ([`Settling`]).
pub fn key_status(key: &str, snapshot: &Snapshot, in_flight: &BTreeSet<String>) -> KeyStatus {
    if snapshot.max_tier == 0 && PAID_KEYS.contains(&key) {
        return KeyStatus::Locked;
    }
    if in_flight.contains(key) {
        return KeyStatus::Applying;
    }
    if PROTECTION_KEYS.contains(&key)
        && snapshot.protection_applied.get(key) != snapshot.settings.get(key)
    {
        match reason(&snapshot.helper_state) {
            Some(reason) => return KeyStatus::NotInEffect(reason),
            None if must_hold(key, snapshot) => {
                return KeyStatus::NotInEffect(Reason::NotApplied);
            }
            // Ready, and the kernel holds nothing of it now anyway: the
            // daemon sends it whole when it is needed (the standard kill
            // switch and split tunneling at the next Connect).
            None => {}
        }
    }
    if snapshot.pending_settings.iter().any(|k| k == key) {
        return KeyStatus::PendingReconnect;
    }
    KeyStatus::InEffect
}

/// Whether the kernel should hold the saved value of the protection `key`
/// now (`ProtectionApplied` shows off once a read of the service finds
/// nothing of Velia, as after `--recover`): advanced always, standard and
/// split tunneling while engaged (from `Connect` to its end, and while the
/// standard kill switch still blocks after a drop), allow LAN with a kill
/// switch that must hold, and a kill switch turned off (nothing at all).
fn must_hold(key: &str, snapshot: &Snapshot) -> bool {
    use velia_dbus::connection_state::{CONNECTED, CONNECTING, RECONNECTING};
    let engaged = snapshot.kill_switch_active
        || [CONNECTING, CONNECTED, RECONNECTING].contains(&snapshot.connection_state.as_str());
    let kill_switch = snapshot
        .settings
        .get("KillSwitch")
        .and_then(SettingValue::as_text)
        .unwrap_or("off");
    let kill_switch_holds = kill_switch == "advanced" || (kill_switch == "standard" && engaged);
    match key {
        "KillSwitch" => kill_switch != "standard" || engaged,
        "AllowLan" => kill_switch_holds,
        _ => engaged,
    }
}

/// The keys of `Settings` the calls in flight change, from the busy names
/// of the client: `SetSettings:<Key>` its key, `DisableKillSwitch`
/// `KillSwitch`, `ResetSettings` every key.
pub fn keys_in_flight(busy: &[String], snapshot: &Snapshot) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    for name in busy {
        if let Some(key) = name.strip_prefix("SetSettings:") {
            keys.insert(key.to_string());
        } else if name == "DisableKillSwitch" {
            keys.insert("KillSwitch".to_string());
        } else if name == "ResetSettings" {
            keys.extend(snapshot.settings.keys().cloned());
        }
    }
    keys
}

/// The call in flight that no other change of the settings may overlap:
/// `ResetSettings` (every key) or `DisableKillSwitch` (it may wait minutes
/// for an administrator password, and the daemon sends the whole policy
/// again once it answered). `ResetSettings` first when both run.
pub fn exclusive_call(busy: &[String]) -> Option<&'static str> {
    ["ResetSettings", "DisableKillSwitch"]
        .into_iter()
        .find(|call| busy.iter().any(|name| name == call))
}

/// Whether a call that changes the settings is in flight: a
/// `SetSettings:<Key>`, `ResetSettings` or `DisableKillSwitch`.
pub fn settings_call(busy: &[String]) -> bool {
    exclusive_call(busy).is_some() || busy.iter().any(|name| name.starts_with("SetSettings:"))
}

/// One refusal of the daemon: what it said, which call it answered, and
/// the state it describes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// The D-Bus error name, such as `NotAuthorized`.
    pub name: String,
    pub message: String,
    /// The method that was refused: `SetSettings`, `DisableKillSwitch` or
    /// `ResetSettings`.
    pub call: String,
    /// Grows with each refusal: a page made after it can leave it out.
    pub serial: u64,
    /// The state the refusal speaks about ([`context`]), and until when a
    /// change of it still counts as part of the refused call (its signals
    /// may come after the reply).
    context: String,
    settles_at: Instant,
}

/// How long after a refusal the state it describes may still change as
/// part of the same call.
pub const REFUSAL_SETTLE: Duration = Duration::from_secs(2);

/// The state a refusal of `key` describes: its saved value, what the
/// service holds of it, and the service's state. When it changes, the
/// refusal no longer describes what the page shows.
pub fn context(key: &str, snapshot: &Snapshot) -> String {
    format!(
        "{:?}|{:?}|{}",
        snapshot.settings.get(key),
        snapshot.protection_applied.get(key),
        snapshot.helper_state
    )
}

/// The daemon's refusal of the last change of each key, until a new change
/// of the key starts, a change of it works, or the state it describes
/// changes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Refusals {
    by_key: BTreeMap<String, Refusal>,
    serial: u64,
}

impl Refusals {
    /// Changes of `keys` started: their old refusals go.
    pub fn started(&mut self, keys: &BTreeSet<String>) {
        self.by_key.retain(|key, _| !keys.contains(key));
    }

    /// A call `call` that changed `keys` ended at `now`; `error` is its
    /// error name and message.
    pub fn finished(
        &mut self,
        keys: &BTreeSet<String>,
        call: &str,
        error: Option<(&str, &str)>,
        snapshot: &Snapshot,
        now: Instant,
    ) {
        if error.is_some() {
            self.serial += 1;
        }
        for key in keys {
            match error {
                Some((name, message)) => {
                    self.by_key.insert(
                        key.clone(),
                        Refusal {
                            name: name.to_string(),
                            message: message.to_string(),
                            call: call.to_string(),
                            serial: self.serial,
                            context: context(key, snapshot),
                            settles_at: now + REFUSAL_SETTLE,
                        },
                    );
                }
                None => {
                    self.by_key.remove(key);
                }
            }
        }
    }

    /// The daemon's state is `snapshot` at `now`: a refusal whose state
    /// changed after its call settled goes; one still settling follows it.
    pub fn follow(&mut self, snapshot: &Snapshot, now: Instant) {
        self.by_key.retain(|key, refusal| {
            let current = context(key, snapshot);
            if now < refusal.settles_at {
                refusal.context = current;
                true
            } else {
                refusal.context == current
            }
        });
    }

    /// Key → refusal.
    pub fn all(&self) -> &BTreeMap<String, Refusal> {
        &self.by_key
    }

    pub fn clear(&mut self) {
        self.by_key.clear();
    }
}

/// How long a protection key stays "applying" after the reply of its
/// change, while `ProtectionApplied` does not show it: the daemon answers
/// `SetSettings` after at most 1 s and the policy may still be on its way.
pub const SETTLE_LIMIT: Duration = Duration::from_secs(30);

/// The protection keys whose change was answered but is not yet in
/// `ProtectionApplied`.
#[derive(Clone, Debug, Default)]
pub struct Settling(BTreeMap<String, Instant>);

impl Settling {
    /// A change of `keys` was answered at `now` without an error.
    pub fn answered(&mut self, keys: &BTreeSet<String>, now: Instant) {
        for key in keys
            .iter()
            .filter(|k| PROTECTION_KEYS.contains(&k.as_str()))
        {
            self.0.insert(key.clone(), now + SETTLE_LIMIT);
        }
    }

    /// A change of `keys` failed: nothing is on its way.
    pub fn forget(&mut self, keys: &BTreeSet<String>) {
        self.0.retain(|key, _| !keys.contains(key));
    }

    /// The keys still on their way at `now`: not yet in `ProtectionApplied`,
    /// within [`SETTLE_LIMIT`], while the service is not refusing or
    /// missing. The others are forgotten.
    pub fn keys(&mut self, snapshot: &Snapshot, now: Instant) -> BTreeSet<String> {
        let refusing = reason(&snapshot.helper_state).is_some();
        self.0.retain(|key, until| {
            now < *until
                && !refusing
                && snapshot.protection_applied.get(key) != snapshot.settings.get(key)
        });
        self.0.keys().cloned().collect()
    }

    /// The earliest end of a wait, to look again then.
    pub fn next_end(&self) -> Option<Instant> {
        self.0.values().min().copied()
    }

    pub fn clear(&mut self) {
        self.0.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_string()).collect()
    }

    fn snapshot(kill_switch: &str, applied: &str, helper: &str) -> Snapshot {
        let mut snapshot = Snapshot::default();
        snapshot
            .settings
            .insert("KillSwitch".into(), SettingValue::Text(kill_switch.into()));
        snapshot
            .protection_applied
            .insert("KillSwitch".into(), SettingValue::Text(applied.into()));
        snapshot.helper_state = helper.into();
        snapshot
    }

    #[test]
    fn a_refusal_names_its_call_and_goes_with_its_state() {
        let keys: BTreeSet<String> = ["KillSwitch".to_string()].into();
        let at = Instant::now();
        let mut refusals = Refusals::default();
        let before = snapshot("standard", "standard", "ready");
        refusals.finished(
            &keys,
            "DisableKillSwitch",
            Some(("NotAuthorized", "no")),
            &before,
            at,
        );
        let refusal = &refusals.all()["KillSwitch"];
        assert_eq!(refusal.call, "DisableKillSwitch");
        assert_eq!(refusal.serial, 1);
        // The call's own signals, after its reply: the refusal stays.
        let refused = snapshot("standard", "standard", "not-authorized");
        refusals.follow(&refused, at + Duration::from_millis(300));
        refusals.follow(&refused, at + REFUSAL_SETTLE * 2);
        assert!(refusals.all().contains_key("KillSwitch"));
        // Later the service goes away: the refusal no longer describes it.
        refusals.follow(
            &snapshot("standard", "off", "unavailable"),
            at + REFUSAL_SETTLE * 3,
        );
        assert!(refusals.all().is_empty());
        // A second refusal has a new serial; a change that works clears it.
        refusals.finished(&keys, "ResetSettings", Some(("Failed", "x")), &before, at);
        assert_eq!(refusals.all()["KillSwitch"].serial, 2);
        refusals.finished(&keys, "SetSettings", None, &before, at);
        assert!(refusals.all().is_empty());
    }

    #[test]
    fn reset_and_disable_hold_every_other_change() {
        assert_eq!(exclusive_call(&names(&[])), None);
        assert_eq!(
            exclusive_call(&names(&["SetSettings:Ipv6", "Connect"])),
            None
        );
        assert_eq!(
            exclusive_call(&names(&["DisableKillSwitch"])),
            Some("DisableKillSwitch")
        );
        assert_eq!(
            exclusive_call(&names(&["DisableKillSwitch", "ResetSettings"])),
            Some("ResetSettings")
        );
        assert!(!settings_call(&names(&["Connect", "Reconnect"])));
        assert!(settings_call(&names(&["SetSettings:KillSwitch"])));
        assert!(settings_call(&names(&["ResetSettings"])));
        assert!(settings_call(&names(&["DisableKillSwitch"])));
    }
}
