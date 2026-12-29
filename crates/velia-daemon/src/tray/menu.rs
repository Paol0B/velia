//! The menu of the tray icon, `com.canonical.dbusmenu` at `/MenuBar`
//! (version 3): Open Velia, Connect, Disconnect, a separator and Quit.
//!
//! Connect and Disconnect are enabled from the state alone. Quit closes the
//! windows of the app and takes the icon away until the daemon starts
//! again; the VPN does not change.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use velia_core::profiles::{Profile, default_profiles};
use velia_core::recents::TargetValue;
use velia_dbus::{connection_state, keys, session_state};
use zbus::Structure;
use zbus::Variant;
use zbus::object_server::SignalEmitter;

use super::Shared;
use crate::config::IsoCodes;
use crate::countries::country_name;
use crate::t;
use crate::{DaemonState, GuiMode, connection};

pub(super) const OPEN: i32 = 1;
pub(super) const CONNECT: i32 = 2;
pub(super) const DISCONNECT: i32 = 3;
pub(super) const SEPARATOR: i32 = 4;
pub(super) const QUIT: i32 = 5;
/// The submenu of the recent connections; its items are
/// [`RECENT_FIRST`]..[`RECENT_FIRST`] + [`MAX_RECENT`].
pub(super) const RECENT_MENU: i32 = 6;
pub(super) const RECENT_FIRST: i32 = 10;
pub(super) const MAX_RECENT: usize = 6;

const ITEMS: [i32; 6] = [OPEN, CONNECT, RECENT_MENU, DISCONNECT, SEPARATOR, QUIT];

/// `Connect` is for a logged in account with no tunnel.
pub(super) fn connect_enabled(state: &DaemonState) -> bool {
    state.session_state == session_state::LOGGED_IN
        && state.connection_state == connection_state::DISCONNECTED
}

/// `Disconnect` is for a tunnel that is coming up, up, or coming back.
pub(super) fn disconnect_enabled(state: &DaemonState) -> bool {
    matches!(
        state.connection_state,
        connection_state::CONNECTING | connection_state::CONNECTED | connection_state::RECONNECTING
    )
}

/// The recent connections are for a logged in account, except while a
/// tunnel is coming up or going down.
pub(super) fn recent_enabled(state: &DaemonState) -> bool {
    state.session_state == session_state::LOGGED_IN
        && !matches!(
            state.connection_state,
            connection_state::CONNECTING | connection_state::DISCONNECTING
        )
}

/// A recent connection of the submenu: what it is called and where it goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct RecentItem {
    pub(super) label: String,
    pub(super) target: BTreeMap<String, TargetValue>,
    /// The name of its profile, when it is one: what the label came from,
    /// to know when it must be worked out again.
    profile: Option<String>,
}

/// What the menu shows besides its fixed texts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct MenuState {
    pub(super) connect: bool,
    pub(super) disconnect: bool,
    pub(super) recent: bool,
    /// Add `Switch` to a recent's `Connect`: a tunnel is up or coming back.
    pub(super) switch: bool,
    pub(super) recents: Vec<RecentItem>,
}

impl MenuState {
    /// The state of the menu for `state`, with the labels of `previous`
    /// where the recents are the same (so that nothing is read again), and
    /// the names of the countries from `iso` otherwise. Reads files when it
    /// must: see [`MenuState::reads`].
    pub(super) fn of(
        state: &DaemonState,
        previous: Option<&MenuState>,
        iso: Option<&IsoCodes>,
    ) -> MenuState {
        let recents = raw_recents(state)
            .into_iter()
            .map(|(target, profile)| {
                let known = previous.and_then(|menu| menu.known(&target, &profile));
                let label = match known {
                    Some(item) => item.label.clone(),
                    None => recent_label(&target, profile.as_deref(), |code| match iso {
                        Some(iso) => country_name(&iso.json, iso.mo.as_deref(), code),
                        None => code.to_string(),
                    }),
                };
                RecentItem {
                    label,
                    target,
                    profile,
                }
            })
            .collect();
        MenuState {
            connect: connect_enabled(state),
            disconnect: disconnect_enabled(state),
            recent: recent_enabled(state),
            switch: matches!(
                state.connection_state,
                connection_state::CONNECTED | connection_state::RECONNECTING
            ),
            recents,
        }
    }

    /// Whether [`MenuState::of`] has a label to work out for `state`, which
    /// reads files.
    pub(super) fn reads(state: &DaemonState, previous: Option<&MenuState>) -> bool {
        raw_recents(state).iter().any(|(target, profile)| {
            previous.is_none_or(|menu| menu.known(target, profile).is_none())
        })
    }

    fn known(
        &self,
        target: &BTreeMap<String, TargetValue>,
        profile: &Option<String>,
    ) -> Option<&RecentItem> {
        self.recents
            .iter()
            .find(|item| item.target == *target && item.profile == *profile)
    }

    /// The target of the recent whose menu item is `id`.
    pub(super) fn recent_target(&self, id: i32) -> Option<&BTreeMap<String, TargetValue>> {
        let index = usize::try_from(id.checked_sub(RECENT_FIRST)?).ok()?;
        self.recents.get(index).map(|item| &item.target)
    }

    fn knows(&self, id: i32) -> bool {
        id == 0 || ITEMS.contains(&id) || self.recent_target(id).is_some()
    }
}

/// The recent connections the menu shows, with the name of their profile.
fn raw_recents(state: &DaemonState) -> Vec<(BTreeMap<String, TargetValue>, Option<String>)> {
    let profiles = state
        .settings
        .profiles
        .clone()
        .unwrap_or_else(default_profiles);
    state
        .recents
        .as_slice()
        .iter()
        .take(MAX_RECENT)
        .map(|recent| {
            (
                recent.target.clone(),
                profile_name(&recent.target, &profiles),
            )
        })
        .collect()
}

fn text_of<'a>(target: &'a BTreeMap<String, TargetValue>, key: &str) -> Option<&'a str> {
    match target.get(key) {
        Some(TargetValue::Text(text)) if !text.is_empty() => Some(text),
        _ => None,
    }
}

/// The name of the profile a recent goes to, when it is one.
fn profile_name(target: &BTreeMap<String, TargetValue>, profiles: &[Profile]) -> Option<String> {
    let id = text_of(target, keys::PROFILE)?;
    profiles
        .iter()
        .find(|profile| profile.id == id)
        .map(|profile| profile.name.clone())
}

/// What a recent connection is called: the profile's name; or the country,
/// then the city or the server (`Switzerland, Zurich`). `country` names a
/// country from its code.
pub(super) fn recent_label(
    target: &BTreeMap<String, TargetValue>,
    profile: Option<&str>,
    country: impl Fn(&str) -> String,
) -> String {
    if let Some(name) = profile {
        return name.to_string();
    }
    let place = text_of(target, keys::CITY).or_else(|| text_of(target, keys::SERVER));
    let parts: Vec<String> = text_of(target, keys::COUNTRY)
        .map(country)
        .into_iter()
        .chain(place.map(str::to_string))
        .collect();
    if parts.is_empty() {
        // A target with neither: its feature, as the daemon names it.
        return text_of(target, keys::FEATURE)
            .or_else(|| text_of(target, keys::PROFILE))
            .unwrap_or_default()
            .to_string();
    }
    parts.join(", ")
}

/// The target of a recent as the `Connect` call takes it, with `Switch`
/// while a tunnel is up.
pub(super) fn connect_target(
    target: &BTreeMap<String, TargetValue>,
    switch: bool,
) -> HashMap<String, zbus::OwnedVariant> {
    let mut call: HashMap<String, zbus::OwnedVariant> = target
        .iter()
        .filter_map(|(key, value)| {
            let variant = match value {
                TargetValue::Text(text) => Variant::from(text.as_str()),
                TargetValue::Flag(flag) => Variant::from(*flag),
            };
            Some((key.clone(), zbus::OwnedVariant::try_from(variant).ok()?))
        })
        .collect();
    if switch && let Ok(value) = zbus::OwnedVariant::try_from(Variant::from(true)) {
        call.insert(keys::SWITCH.to_string(), value);
    }
    call
}

/// The properties of item `id`, only the names in `wanted` unless it is
/// empty.
fn properties(id: i32, menu: &MenuState, wanted: &[String]) -> HashMap<String, Variant<'static>> {
    let mut all: Vec<(&str, Variant<'static>)> = Vec::new();
    match id {
        0 => all.push(("children-display", Variant::from("submenu"))),
        SEPARATOR => all.push(("type", Variant::from("separator"))),
        RECENT_MENU => {
            all.push(("label", Variant::from(t!("Recent connections"))));
            all.push(("enabled", Variant::from(menu.recent)));
            all.push(("children-display", Variant::from("submenu")));
        }
        id if id >= RECENT_FIRST => {
            let label = menu
                .recents
                .get((id - RECENT_FIRST) as usize)
                .map(|item| item.label.clone())
                .unwrap_or_default();
            all.push(("label", Variant::from(label)));
            all.push(("enabled", Variant::from(menu.recent)));
        }
        _ => {
            let (label, enabled) = match id {
                OPEN => (t!("Open Velia"), true),
                CONNECT => (t!("Connect"), menu.connect),
                DISCONNECT => (t!("Disconnect"), menu.disconnect),
                _ => (t!("Quit"), true),
            };
            all.push(("label", Variant::from(label)));
            all.push(("enabled", Variant::from(enabled)));
        }
    }
    all.into_iter()
        .filter(|(name, _)| wanted.is_empty() || wanted.iter().any(|w| w == name))
        .map(|(name, value)| (name.to_string(), value))
        .collect()
}

/// The ids under `id`.
fn children(id: i32, menu: &MenuState) -> Vec<i32> {
    match id {
        0 => ITEMS.to_vec(),
        RECENT_MENU => (0..menu.recents.len())
            .map(|i| RECENT_FIRST + i as i32)
            .collect(),
        _ => Vec::new(),
    }
}

/// `depth` levels of the layout under `id`, all of them when it is
/// negative.
fn layout(id: i32, depth: i32, menu: &MenuState, wanted: &[String]) -> Layout {
    let next = if depth < 0 { -1 } else { depth - 1 };
    let below = match depth {
        0 => Vec::new(),
        _ => children(id, menu)
            .into_iter()
            .map(|child| {
                let (id, props, grand) = layout(child, next, menu, wanted);
                Variant::from(node(id, props, grand))
            })
            .collect(),
    };
    (id, properties(id, menu, wanted), below)
}

type Props = HashMap<String, Variant<'static>>;

/// `(ia{sv}av)`: an item, its properties and its children.
type Layout = (i32, Props, Vec<Variant<'static>>);

fn node(id: i32, props: Props, children: Vec<Variant<'static>>) -> Structure<'static> {
    Structure::from((id, props, children))
}

pub(super) struct Menu {
    pub(super) shared: Arc<Shared>,
}

#[zbus::interface(name = "com.canonical.dbusmenu")]
impl Menu {
    fn get_layout(
        &self,
        parent_id: i32,
        recursion_depth: i32,
        property_names: Vec<String>,
    ) -> zbus::fdo::Result<(u32, Layout)> {
        let menu = self.shared.menu();
        let revision = self.shared.menu_revision();
        if !menu.knows(parent_id) {
            return Err(zbus::fdo::Error::InvalidArgs(format!(
                "no menu item {parent_id}"
            )));
        }
        Ok((
            revision,
            layout(parent_id, recursion_depth, &menu, &property_names),
        ))
    }

    fn get_group_properties(
        &self,
        ids: Vec<i32>,
        property_names: Vec<String>,
    ) -> Vec<(i32, Props)> {
        let menu = self.shared.menu();
        let ids = if ids.is_empty() { ITEMS.to_vec() } else { ids };
        ids.into_iter()
            .filter(|id| *id != 0 && menu.knows(*id))
            .map(|id| (id, properties(id, &menu, &property_names)))
            .collect()
    }

    fn get_property(&self, id: i32, name: String) -> zbus::fdo::Result<Variant<'static>> {
        let menu = self.shared.menu();
        properties(id, &menu, std::slice::from_ref(&name))
            .remove(&name)
            .ok_or_else(|| zbus::fdo::Error::InvalidArgs(format!("no property {name} of {id}")))
    }

    fn event(&self, id: i32, event_id: String, _data: Variant<'_>, _timestamp: u32) {
        if event_id == "clicked" {
            self.shared.clicked(id);
        }
    }

    fn event_group(&self, events: Vec<(i32, String, Variant<'_>, u32)>) -> Vec<i32> {
        let menu = self.shared.menu();
        let mut unknown = Vec::new();
        for (id, event_id, _, _) in events {
            if id == 0 || !menu.knows(id) {
                unknown.push(id);
            } else if event_id == "clicked" {
                self.shared.clicked(id);
            }
        }
        unknown
    }

    /// Nothing to prepare: the layout is always current.
    fn about_to_show(&self, _id: i32) -> bool {
        false
    }

    fn about_to_show_group(&self, _ids: Vec<i32>) -> (Vec<i32>, Vec<i32>) {
        (Vec::new(), Vec::new())
    }

    #[zbus(property)]
    fn version(&self) -> u32 {
        3
    }

    #[zbus(property)]
    fn text_direction(&self) -> String {
        "ltr".to_string()
    }

    #[zbus(property)]
    fn status(&self) -> String {
        "normal".to_string()
    }

    #[zbus(property)]
    fn icon_theme_path(&self) -> Vec<String> {
        Vec::new()
    }

    #[zbus(signal)]
    pub(super) async fn layout_updated(
        emitter: &SignalEmitter<'_>,
        revision: u32,
        parent: i32,
    ) -> zbus::Result<()>;
}

impl Shared {
    /// A click on item `id`, from the menu. Runs in a task of its own: the
    /// menu answers at once.
    fn clicked(self: &Arc<Self>, id: i32) {
        let shared = Arc::clone(self);
        tokio::spawn(async move {
            match id {
                OPEN => shared.open(GuiMode::Main).await,
                CONNECT => {
                    if connect_enabled(&shared.daemon.state.snapshot())
                        && let Err(e) = connection::connect(
                            Arc::clone(&shared.daemon),
                            connection::default_target(),
                        )
                        .await
                    {
                        tracing::warn!("cannot connect from the tray menu: {e}");
                    }
                }
                id if id >= RECENT_FIRST => {
                    let menu = shared.menu();
                    if menu.recent
                        && let Some(target) = menu.recent_target(id)
                        && let Err(e) = connection::connect(
                            Arc::clone(&shared.daemon),
                            connect_target(target, menu.switch),
                        )
                        .await
                    {
                        tracing::warn!("cannot connect from the tray menu: {e}");
                    }
                }
                DISCONNECT => {
                    if disconnect_enabled(&shared.daemon.state.snapshot())
                        && let Err(e) =
                            connection::disconnect_command(Arc::clone(&shared.daemon)).await
                    {
                        tracing::warn!("cannot disconnect from the tray menu: {e}");
                    }
                }
                QUIT => {
                    shared.daemon.gui.quit().await;
                    shared.hide();
                }
                _ => {}
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enabled_follows_session_and_connection() {
        let state = |session, connection| DaemonState {
            session_state: session,
            connection_state: connection,
            ..DaemonState::default()
        };
        let cases = [
            (
                session_state::LOGGED_IN,
                connection_state::DISCONNECTED,
                true,
                false,
            ),
            (
                session_state::LOGGED_IN,
                connection_state::CONNECTING,
                false,
                true,
            ),
            (
                session_state::LOGGED_IN,
                connection_state::CONNECTED,
                false,
                true,
            ),
            (
                session_state::LOGGED_IN,
                connection_state::RECONNECTING,
                false,
                true,
            ),
            (
                session_state::LOGGED_IN,
                connection_state::DISCONNECTING,
                false,
                false,
            ),
            (
                session_state::LOGGED_OUT,
                connection_state::DISCONNECTED,
                false,
                false,
            ),
            (
                session_state::RESTORING,
                connection_state::DISCONNECTED,
                false,
                false,
            ),
        ];
        for (session, connection, connect, disconnect) in cases {
            let s = state(session, connection);
            assert_eq!(connect_enabled(&s), connect, "{session} {connection}");
            assert_eq!(disconnect_enabled(&s), disconnect, "{session} {connection}");
        }
    }

    fn menu(connect: bool, disconnect: bool) -> MenuState {
        MenuState {
            connect,
            disconnect,
            recent: true,
            switch: false,
            recents: Vec::new(),
        }
    }

    #[test]
    fn properties_are_filtered_by_name() {
        let all = properties(CONNECT, &menu(true, false), &[]);
        assert_eq!(all.len(), 2);
        let only = properties(CONNECT, &menu(true, false), &["label".to_string()]);
        assert_eq!(only.keys().collect::<Vec<_>>(), ["label"]);
        assert!(properties(SEPARATOR, &menu(true, true), &["label".to_string()]).is_empty());
    }

    fn target(pairs: &[(&str, &str)]) -> BTreeMap<String, TargetValue> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), TargetValue::Text(v.to_string())))
            .collect()
    }

    fn name(code: &str) -> String {
        match code {
            "CH" => "Switzerland".to_string(),
            other => other.to_string(),
        }
    }

    #[test]
    fn recent_labels() {
        let label = |pairs: &[(&str, &str)], profile: Option<&str>| {
            recent_label(&target(pairs), profile, name)
        };
        assert_eq!(label(&[("Country", "CH")], None), "Switzerland");
        assert_eq!(
            label(&[("Country", "CH"), ("City", "Zurich")], None),
            "Switzerland, Zurich"
        );
        // The city, not the server, when it has both.
        assert_eq!(
            label(
                &[("Country", "CH"), ("City", "Zurich"), ("Server", "CH#1")],
                None
            ),
            "Switzerland, Zurich"
        );
        assert_eq!(
            label(&[("Country", "CH"), ("Server", "CH#12")], None),
            "Switzerland, CH#12"
        );
        assert_eq!(label(&[("Server", "CH#12")], None), "CH#12");
        // An unknown country shows its code.
        assert_eq!(label(&[("Country", "XX")], None), "XX");
        // A profile is its name.
        assert_eq!(
            label(&[("Profile", "streaming")], Some("Streaming")),
            "Streaming"
        );
        assert_eq!(label(&[("Feature", "p2p")], None), "p2p");
    }

    #[test]
    fn a_recent_is_a_connect_target_with_switch_while_connected() {
        let recent = target(&[("Country", "CH")]);
        let plain = connect_target(&recent, false);
        assert_eq!(plain.len(), 1);
        assert_eq!(String::try_from(plain["Country"].clone()).unwrap(), "CH");
        let switching = connect_target(&recent, true);
        assert!(bool::try_from(switching["Switch"].clone()).unwrap());
        let flag = BTreeMap::from([("Random".to_string(), TargetValue::Flag(true))]);
        assert!(bool::try_from(connect_target(&flag, false)["Random"].clone()).unwrap());
    }
}
