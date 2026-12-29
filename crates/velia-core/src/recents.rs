//! The rules of the recent connections, without disk or D-Bus: the
//! daemon keeps the list in `recents.json` and shows it in `Recents`.
//!
//! As win-app (`MAXIMUM_RECENT_CONNECTIONS = 6`): at most [`MAX_UNPINNED`]
//! recents that are not pinned, the oldest going first, and at most
//! [`MAX_PINNED`] pinned ones, always first. A recent is the target of a
//! `Connect` that reached `connected`, without `Protocol` and `Switch`; the
//! fastest server (`{}`) and `Random` are never recorded.
//!
//! Targets are kept in canonical form ([`canonical`]), and
//! the list also keeps the target of the last connection ([`Recents::last`]),
//! the fastest server and `Random` included. `recents.json` is then an
//! object, `{"recents": [...], "last": {...}}`; the array of older versions
//! is still read.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// The most recents that are not pinned.
pub const MAX_UNPINNED: usize = 6;
/// The most pinned recents.
pub const MAX_PINNED: usize = 20;

/// The keys of a target that a recent never holds.
const DROPPED: [&str; 2] = ["Protocol", "Switch"];
/// The key of a target at random, never recorded.
const RANDOM: &str = "Random";
/// The key of a profile's id in a target.
const PROFILE: &str = "Profile";
/// The keys whose text is a country code: upper case.
const UPPER: [&str; 1] = ["Country"];
/// The keys whose text is a value of a fixed set: lower case.
const LOWER: [&str; 1] = ["Feature"];

/// `target` in the form every recent has: country codes in upper case,
/// `Feature` in lower case. The other values stay as given.
pub fn canonical(target: &BTreeMap<String, TargetValue>) -> BTreeMap<String, TargetValue> {
    target
        .iter()
        .map(|(key, value)| {
            let value = match value {
                TargetValue::Text(text) if UPPER.contains(&key.as_str()) => {
                    TargetValue::Text(text.to_ascii_uppercase())
                }
                TargetValue::Text(text) if LOWER.contains(&key.as_str()) => {
                    TargetValue::Text(text.to_ascii_lowercase())
                }
                other => other.clone(),
            };
            (key.clone(), value)
        })
        .collect()
}

/// `target` without `Protocol` and `Switch`, in canonical form.
fn without_dropped(target: &BTreeMap<String, TargetValue>) -> BTreeMap<String, TargetValue> {
    let mut target = canonical(target);
    for key in DROPPED {
        target.remove(key);
    }
    target
}

/// `target` without `Protocol` and `Switch`, in canonical form, unless it is
/// then the fastest server or `Random`, which are never recorded.
fn recordable(target: &BTreeMap<String, TargetValue>) -> Option<BTreeMap<String, TargetValue>> {
    let target = without_dropped(target);
    let random = target.get(RANDOM) == Some(&TargetValue::Flag(true));
    (!target.is_empty() && !random).then_some(target)
}

/// One value of a target: the `s` and `b` values of a `Connect` target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum TargetValue {
    Text(String),
    Flag(bool),
}

/// A recent connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recent {
    pub target: BTreeMap<String, TargetValue>,
    pub pinned: bool,
}

/// Why a change of the recents was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RecentsError {
    #[error("no recent has this target")]
    Unknown,
    #[error("there are already {MAX_PINNED} pinned recents, the most allowed")]
    TooManyPinned,
}

/// The recents: the pinned ones first, then the others from the most recent;
/// and the target of the last connection.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "RecentsFile")]
pub struct Recents {
    recents: Vec<Recent>,
    last: Option<BTreeMap<String, TargetValue>>,
}

/// `recents.json`: the object, or the array of older versions.
#[derive(Deserialize)]
#[serde(untagged)]
enum RecentsFile {
    Current {
        recents: Vec<Recent>,
        #[serde(default)]
        last: Option<BTreeMap<String, TargetValue>>,
    },
    Stage4(Vec<Recent>),
}

impl From<RecentsFile> for Recents {
    fn from(file: RecentsFile) -> Recents {
        match file {
            RecentsFile::Current { recents, last } => Recents { recents, last },
            RecentsFile::Stage4(recents) => Recents {
                recents,
                last: None,
            },
        }
    }
}

impl Recents {
    /// Records `target`, the target of a connection that reached
    /// `connected`, as the last connection, and as the most recent of its
    /// kind: first among the pinned ones if it is pinned, else first among
    /// the others. The fastest server (`{}`) and `Random` are only the last
    /// connection. `Protocol` and `Switch` are dropped first. Whether
    /// anything changed.
    pub fn record(&mut self, target: BTreeMap<String, TargetValue>) -> bool {
        let last = without_dropped(&target);
        let last_changed = self.last.as_ref() != Some(&last);
        self.last = Some(last);
        let Some(target) = recordable(&target) else {
            return last_changed;
        };
        let pinned = match self.position(&target) {
            Some(index) => self.recents.remove(index).pinned,
            None => false,
        };
        let at = if pinned { 0 } else { self.pinned_count() };
        self.recents.insert(at, Recent { target, pinned });
        self.trim();
        true
    }

    /// The target of the last connection that reached `connected`, without
    /// `Protocol` and `Switch`; `None` before the first.
    pub fn last(&self) -> Option<&BTreeMap<String, TargetValue>> {
        self.last.as_ref()
    }

    /// Pins or unpins the recent with `target`.
    pub fn pin(
        &mut self,
        target: &BTreeMap<String, TargetValue>,
        pinned: bool,
    ) -> Result<(), RecentsError> {
        let index = self.position(target).ok_or(RecentsError::Unknown)?;
        if self.recents[index].pinned == pinned {
            return Ok(());
        }
        if pinned && self.pinned_count() >= MAX_PINNED {
            return Err(RecentsError::TooManyPinned);
        }
        let mut recent = self.recents.remove(index);
        recent.pinned = pinned;
        let at = if pinned { 0 } else { self.pinned_count() };
        self.recents.insert(at, recent);
        self.trim();
        Ok(())
    }

    /// Removes the recent with `target`.
    pub fn remove(&mut self, target: &BTreeMap<String, TargetValue>) -> Result<(), RecentsError> {
        let index = self.position(target).ok_or(RecentsError::Unknown)?;
        self.recents.remove(index);
        Ok(())
    }

    /// Drops the recents of the profile `id`, and the last connection when
    /// it went to that profile; whether one was there.
    pub fn forget_profile(&mut self, id: &str) -> bool {
        let before = self.recents.len();
        let profile = TargetValue::Text(id.to_string());
        self.recents
            .retain(|recent| recent.target.get(PROFILE) != Some(&profile));
        let last = self
            .last
            .take_if(|last| last.get(PROFILE) == Some(&profile))
            .is_some();
        last || self.recents.len() != before
    }

    /// The list as these rules keep it: what a file edited by hand, or
    /// written by another version, may not be. Pinned ones first, every
    /// target recorded once, without `Protocol` and `Switch`, never the
    /// fastest server or `Random`, and within the limits.
    pub fn sanitized(self) -> Recents {
        let mut kept = Recents {
            recents: Vec::new(),
            last: self.last.as_ref().map(without_dropped),
        };
        let (pinned, others): (Vec<Recent>, Vec<Recent>) =
            self.recents.into_iter().partition(|recent| recent.pinned);
        // In the order of the file, each target once.
        for recent in pinned {
            if let Some(target) = recordable(&recent.target)
                && kept.position(&target).is_none()
                && kept.recents.len() < MAX_PINNED
            {
                kept.recents.push(Recent {
                    target,
                    pinned: true,
                });
            }
        }
        for recent in others {
            if let Some(target) = recordable(&recent.target)
                && kept.position(&target).is_none()
                && kept.recents.len() < kept.pinned_count() + MAX_UNPINNED
            {
                kept.recents.push(Recent {
                    target,
                    pinned: false,
                });
            }
        }
        kept
    }

    /// The recent with `target`, compared in canonical form.
    fn position(&self, target: &BTreeMap<String, TargetValue>) -> Option<usize> {
        let target = canonical(target);
        self.recents
            .iter()
            .position(|recent| recent.target == target)
    }

    fn pinned_count(&self) -> usize {
        self.recents
            .iter()
            .take_while(|recent| recent.pinned)
            .count()
    }

    /// Drops the oldest recents that are not pinned beyond `MAX_UNPINNED`.
    fn trim(&mut self) {
        let limit = self.pinned_count() + MAX_UNPINNED;
        self.recents.truncate(limit);
    }

    pub fn as_slice(&self) -> &[Recent] {
        &self.recents
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(pairs: &[(&str, TargetValue)]) -> BTreeMap<String, TargetValue> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_string(), value.clone()))
            .collect()
    }

    fn text(value: &str) -> TargetValue {
        TargetValue::Text(value.to_string())
    }

    fn country(code: &str) -> BTreeMap<String, TargetValue> {
        target(&[("Country", text(code))])
    }

    fn targets(recents: &Recents) -> Vec<(BTreeMap<String, TargetValue>, bool)> {
        recents
            .as_slice()
            .iter()
            .map(|r| (r.target.clone(), r.pinned))
            .collect()
    }

    const CODES: [&str; 7] = ["CH", "IT", "SE", "US", "IS", "NL", "DE"];

    #[test]
    fn keeps_the_six_newest() {
        let mut recents = Recents::default();
        for code in CODES {
            assert!(recents.record(country(code)));
        }
        let shown: Vec<_> = targets(&recents).into_iter().map(|(t, _)| t).collect();
        let expected: Vec<_> = CODES.iter().rev().take(6).map(|c| country(c)).collect();
        assert_eq!(shown, expected);
    }

    #[test]
    fn a_target_seen_again_goes_first_without_a_copy() {
        let mut recents = Recents::default();
        for code in ["CH", "IT", "SE"] {
            recents.record(country(code));
        }
        recents.record(country("CH"));
        let shown: Vec<_> = targets(&recents).into_iter().map(|(t, _)| t).collect();
        assert_eq!(shown, [country("CH"), country("SE"), country("IT")]);
    }

    #[test]
    fn fastest_and_random_are_not_recorded() {
        let mut recents = Recents::default();
        // They change the last connection, and only that.
        assert!(recents.record(BTreeMap::new()));
        assert!(!recents.record(BTreeMap::new()));
        assert!(recents.record(target(&[("Random", TargetValue::Flag(true))])));
        // Only the dropped keys: the fastest server.
        assert!(recents.record(target(&[("Protocol", text("stealth"))])));
        assert_eq!(recents.last(), Some(&BTreeMap::new()));
        assert!(recents.as_slice().is_empty());
    }

    #[test]
    fn protocol_and_switch_go() {
        let mut recents = Recents::default();
        recents.record(target(&[
            ("Country", text("CH")),
            ("Protocol", text("stealth")),
            ("Switch", TargetValue::Flag(true)),
        ]));
        assert_eq!(targets(&recents), [(country("CH"), false)]);
    }

    #[test]
    fn pinned_ones_stay_and_come_first() {
        let mut recents = Recents::default();
        recents.record(country("CH"));
        recents.pin(&country("CH"), true).unwrap();
        for code in &CODES[1..] {
            recents.record(country(code));
        }
        let shown = targets(&recents);
        assert_eq!(shown.len(), 7);
        assert_eq!(shown[0], (country("CH"), true));
        assert!(shown[1..].iter().all(|(_, pinned)| !pinned));
        // A pinned target seen again stays pinned, first.
        recents.record(country("DE"));
        recents.pin(&country("DE"), true).unwrap();
        recents.record(country("CH"));
        let shown = targets(&recents);
        assert_eq!(shown[0], (country("CH"), true));
        assert_eq!(shown[1], (country("DE"), true));
        // Unpinned, it goes first among the others.
        recents.pin(&country("CH"), false).unwrap();
        let shown = targets(&recents);
        assert_eq!(shown[0], (country("DE"), true));
        assert_eq!(shown[1], (country("CH"), false));
        assert!(shown.iter().filter(|(_, pinned)| !pinned).count() <= MAX_UNPINNED);
    }

    #[test]
    fn the_21st_pin_is_refused() {
        let mut recents = Recents::default();
        for i in 0..=MAX_PINNED {
            let server = target(&[("Server", text(&format!("CH#{i}")))]);
            recents.record(server.clone());
            let pinned = recents.pin(&server, true);
            if i < MAX_PINNED {
                pinned.unwrap();
            } else {
                assert_eq!(pinned, Err(RecentsError::TooManyPinned));
            }
        }
        let pinned = recents.as_slice().iter().filter(|r| r.pinned).count();
        assert_eq!(pinned, MAX_PINNED);
    }

    #[test]
    fn unknown_targets_are_refused() {
        let mut recents = Recents::default();
        recents.record(country("CH"));
        assert_eq!(
            recents.pin(&country("SE"), true),
            Err(RecentsError::Unknown)
        );
        assert_eq!(recents.remove(&country("SE")), Err(RecentsError::Unknown));
        recents.remove(&country("CH")).unwrap();
        assert!(recents.as_slice().is_empty());
    }

    #[test]
    fn forget_profile_drops_its_recents() {
        let mut recents = Recents::default();
        let profile = target(&[("Profile", text("p-1"))]);
        recents.record(profile.clone());
        recents.record(country("CH"));
        assert!(recents.forget_profile("p-1"));
        assert_eq!(targets(&recents), [(country("CH"), false)]);
        assert!(!recents.forget_profile("p-1"));
    }

    #[test]
    fn a_hand_edited_list_is_sanitized() {
        let mut list = vec![
            Recent {
                target: target(&[("Country", text("CH")), ("Protocol", text("smart"))]),
                pinned: false,
            },
            Recent {
                target: country("CH"),
                pinned: false,
            },
            Recent {
                target: BTreeMap::new(),
                pinned: false,
            },
        ];
        for i in 0..30 {
            list.push(Recent {
                target: target(&[("Server", text(&format!("CH#{i}")))]),
                pinned: i % 2 == 0,
            });
        }
        let recents = Recents {
            recents: list,
            last: None,
        }
        .sanitized();
        let shown = targets(&recents);
        let pinned = shown.iter().take_while(|(_, pinned)| *pinned).count();
        assert_eq!(pinned, 15);
        assert_eq!(shown.len(), 15 + MAX_UNPINNED);
        // The first of the file stays first, once, without `Protocol`.
        assert_eq!(shown[0].0, target(&[("Server", text("CH#0"))]));
        assert_eq!(shown[15].0, country("CH"));
        assert_eq!(shown[16].0, target(&[("Server", text("CH#1"))]));
        assert_eq!(
            shown.iter().filter(|(t, _)| *t == country("CH")).count(),
            1,
            "{shown:?}"
        );
    }

    #[test]
    fn recents_are_canonical() {
        let mut recents = Recents::default();
        recents.record(country("ch"));
        recents.record(country("CH"));
        recents.record(target(&[("Country", text("se")), ("Feature", text("P2P"))]));
        assert_eq!(
            targets(&recents),
            [
                (
                    target(&[("Country", text("SE")), ("Feature", text("p2p"))]),
                    false
                ),
                (country("CH"), false),
            ]
        );
        // A file of an older version with both spellings: one recent.
        let old = r#"[{"target":{"Country":"ch"},"pinned":false},{"target":{"Country":"CH"},"pinned":false}]"#;
        let read: Recents = serde_json::from_str(old).unwrap();
        assert_eq!(targets(&read.sanitized()), [(country("CH"), false)]);
        assert_eq!(
            canonical(&target(&[
                ("Server", text("ch#1")),
                ("City", text("zurich"))
            ])),
            target(&[("Server", text("ch#1")), ("City", text("zurich"))])
        );
    }

    #[test]
    fn last_follows_record() {
        let mut recents = Recents::default();
        assert_eq!(recents.last(), None);
        recents.record(country("ch"));
        assert_eq!(recents.last(), Some(&country("CH")));
        // The fastest server and Random are not recents, but they are the
        // last connection.
        assert!(recents.record(BTreeMap::new()));
        assert_eq!(recents.last(), Some(&BTreeMap::new()));
        let random = target(&[("Random", TargetValue::Flag(true))]);
        recents.record(random.clone());
        assert_eq!(recents.last(), Some(&random));
        assert_eq!(targets(&recents), [(country("CH"), false)]);
        // It survives the file, and a file of an older version has none.
        let text = serde_json::to_string(&recents).unwrap();
        let read: Recents = serde_json::from_str(&text).unwrap();
        assert_eq!(read.sanitized().last(), Some(&random));
        let old: Recents = serde_json::from_str(r#"[]"#).unwrap();
        assert_eq!(old.last(), None);
        // Removing a recent leaves the last connection.
        recents.remove(&country("CH")).unwrap();
        assert_eq!(recents.last(), Some(&random));
    }

    #[test]
    fn json_round_trip() {
        let mut recents = Recents::default();
        recents.record(target(&[("Country", text("CH")), ("City", text("Zurich"))]));
        recents
            .pin(
                &target(&[("Country", text("CH")), ("City", text("Zurich"))]),
                true,
            )
            .unwrap();
        let text = serde_json::to_string(&recents).unwrap();
        assert_eq!(
            text,
            r#"{"recents":[{"target":{"City":"Zurich","Country":"CH"},"pinned":true}],"last":{"City":"Zurich","Country":"CH"}}"#
        );
        assert_eq!(serde_json::from_str::<Recents>(&text).unwrap(), recents);
    }
}
