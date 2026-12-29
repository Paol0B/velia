//! Desktop notifications: `org.freedesktop.Notifications`
//! from the daemon, on the changes of its state and at no other time.
//!
//! What to tell is a pure function of two states ([`notices`]). Like the
//! official app, the notices of status and error are told only while the
//! app is not open; the forwarded port is told in any case. Each kind has
//! one notification of its own that the next of its kind replaces, so that
//! they never pile up. Nothing in a notice is the user's address or a
//! secret: the server's name, the port and the daemon's own messages.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use tokio::sync::broadcast;
use velia_core::{APP_ID, settings::KillSwitchMode};
use velia_dbus::{connection_state, helper_state, last_error};
use zbus::Variant;

use crate::t;
use crate::wifi::{WifiAction, decide, entered};
use crate::{Daemon, DaemonState};

/// The longest wait for the notification server, and for Klipper.
const NOTIFY_WAIT: Duration = Duration::from_secs(5);

const COPY_PORT: &str = "copy-port";
const CONNECT: &str = "connect";

#[zbus::proxy(
    interface = "org.freedesktop.Notifications",
    default_service = "org.freedesktop.Notifications",
    default_path = "/org/freedesktop/Notifications"
)]
trait Notifications {
    #[expect(clippy::too_many_arguments, reason = "the signature of Notify")]
    fn notify(
        &self,
        app_name: &str,
        replaces_id: u32,
        app_icon: &str,
        summary: &str,
        body: &str,
        actions: &[&str],
        hints: HashMap<&str, Variant<'_>>,
        expire_timeout: i32,
    ) -> zbus::Result<u32>;

    #[zbus(signal)]
    fn action_invoked(&self, id: u32, action_key: String) -> zbus::Result<()>;
}

/// Klipper, the clipboard of Plasma.
#[zbus::proxy(
    interface = "org.kde.klipper.klipper",
    default_service = "org.kde.klipper",
    default_path = "/klipper"
)]
trait Klipper {
    #[zbus(name = "setClipboardContents")]
    fn set_clipboard_contents(&self, contents: &str) -> zbus::Result<()>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum NoticeKind {
    Connected,
    TunnelLost,
    Error,
    KillSwitch,
    Port,
    OpenWifi,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Notice {
    pub(crate) kind: NoticeKind,
    pub(crate) title: String,
    pub(crate) body: String,
    /// `(key, label)` pairs.
    pub(crate) actions: Vec<(&'static str, String)>,
    /// Told only while the app is not open.
    pub(crate) only_without_app: bool,
    /// The forwarded port, for the action that copies it.
    pub(crate) port: Option<u16>,
}

/// Leaves the body out: that of the open Wi-Fi notice holds the name of the
/// network, which never goes into a log.
impl std::fmt::Debug for Notice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Notice")
            .field("kind", &self.kind)
            .field("title", &self.title)
            .field("body", &"<hidden>")
            .finish_non_exhaustive()
    }
}

fn notice(kind: NoticeKind, title: String, body: String) -> Notice {
    Notice {
        kind,
        title,
        body,
        actions: Vec::new(),
        // The port and the open network are told with the app open too.
        only_without_app: !matches!(kind, NoticeKind::Port | NoticeKind::OpenWifi),
        port: None,
    }
}

/// The text as a notification body shows it: the server renders markup
/// (`body-markup`), and the text of a server name or of the daemon's own
/// messages comes from the API or NetworkManager.
fn escape_markup(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn tunnel_lost(state: &DaemonState) -> bool {
    state.connection_state == connection_state::RECONNECTING
        && state.last_error.0 == last_error::TUNNEL_LOST
}

fn forwarded_port(state: &DaemonState) -> Option<u16> {
    state
        .connection
        .as_ref()
        .and_then(|connection| connection.forwarded_port)
}

/// What the change from `before` to `after` is told as.
///
/// The setting `Notifications` silences the notices of status and error
/// (`Connected`, `TunnelLost`, `Error`); `PortNotifications` the port. The
/// advanced kill switch and the open Wi-Fi network are warnings, told
/// whatever those say; the open network has its own setting,
/// `OpenWifiWarning`, in [`decide`].
pub(crate) fn notices(before: &DaemonState, after: &DaemonState) -> Vec<Notice> {
    let mut told = Vec::new();
    let status = after.settings.notifications;
    if status
        && before.connection_state != connection_state::CONNECTED
        && after.connection_state == connection_state::CONNECTED
    {
        let body = match after.connection.as_ref() {
            Some(connection) => t!("Connected to %1.", escape_markup(&connection.server)),
            None => t!("Connected to %1.", t!("the VPN")),
        };
        told.push(notice(NoticeKind::Connected, t!("Protected"), body));
    }
    if status && tunnel_lost(after) && !tunnel_lost(before) {
        told.push(notice(
            NoticeKind::TunnelLost,
            t!("Connection lost"),
            t!("Velia is reconnecting."),
        ));
    }
    let (code, message) = &after.last_error;
    if status && (*code != before.last_error.0 || *message != before.last_error.1) {
        let quiet = ["", last_error::SETTINGS, last_error::TUNNEL_LOST];
        if !quiet.contains(&code.as_str()) {
            told.push(notice(
                NoticeKind::Error,
                t!("Velia"),
                escape_markup(message),
            ));
        }
    }
    // Told when a connection ends and the advanced kill switch goes on
    // blocking, and when the internet becomes blocked while the daemon runs:
    // never as the first protection at start (the service's state was not
    // known yet), where the user did not ask for it just now.
    if after.kill_switch_active
        && after.connection_state == connection_state::DISCONNECTED
        && after.settings.kill_switch == KillSwitchMode::Advanced
        && before.helper_state != helper_state::UNKNOWN
        && (!before.kill_switch_active || before.connection_state != connection_state::DISCONNECTED)
    {
        told.push(notice(
            NoticeKind::KillSwitch,
            t!("Advanced kill switch activated"),
            t!("Connect to VPN to restore your internet connection."),
        ));
    }
    if after.settings.port_notifications
        && let Some(port) = forwarded_port(after)
        && forwarded_port(before) != Some(port)
    {
        told.push(Notice {
            actions: vec![(COPY_PORT, t!("Copy port number"))],
            port: Some(port),
            ..notice(
                NoticeKind::Port,
                t!("Port forwarding"),
                t!("Port %1 is forwarded to this computer.", port),
            )
        });
    }
    if entered(before, after)
        && let Some(wifi) = &after.wifi
        && matches!(
            decide(wifi, &after.settings, after, None),
            WifiAction::Warn | WifiAction::ConnectAndWarn
        )
    {
        told.push(Notice {
            actions: vec![(CONNECT, t!("Connect"))],
            ..notice(
                NoticeKind::OpenWifi,
                t!("Unsecured Wi-Fi"),
                t!(
                    "\"%1\" is an open network. Connect to VPN to protect your traffic.",
                    escape_markup(&wifi.ssid)
                ),
            )
        });
    }
    told
}

/// Follows the state and the clicks on notifications, in a task. Without a
/// notification server the notices are dropped, with a line in the log.
pub(crate) async fn start(conn: &zbus::Connection, daemon: &Arc<Daemon>) {
    let proxy = match NotificationsProxy::new(conn).await {
        Ok(proxy) => proxy,
        Err(e) => {
            tracing::warn!("no notifications: {e}");
            return;
        }
    };
    let actions = match proxy.receive_action_invoked().await {
        Ok(actions) => actions,
        Err(e) => {
            tracing::warn!("no notifications: {e}");
            return;
        }
    };
    // Before the snapshot: a change in between is seen twice, not missed.
    let states = daemon.state.subscribe();
    let before = daemon.state.snapshot();
    tokio::spawn(follow(
        conn.clone(),
        Arc::clone(daemon),
        proxy,
        actions,
        states,
        before,
    ));
}

/// The notification each kind last showed, and the port of the last port
/// notice.
#[derive(Default)]
struct Shown {
    ids: HashMap<NoticeKind, u32>,
    port: Option<u16>,
}

async fn follow(
    conn: zbus::Connection,
    daemon: Arc<Daemon>,
    proxy: NotificationsProxy<'static>,
    mut actions: ActionInvokedStream,
    mut states: broadcast::Receiver<Arc<DaemonState>>,
    mut before: DaemonState,
) {
    let mut shown = Shown::default();
    loop {
        tokio::select! {
            received = states.recv() => {
                let after = match received {
                    Ok(after) => after,
                    // Fell behind: the states kept arrive in order and end
                    // at the latest; what was dropped is not told.
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => return,
                };
                let told = notices(&before, &after);
                before = DaemonState::clone(&after);
                if told.is_empty() {
                    continue;
                }
                let app_open = if told.iter().any(|n| n.only_without_app) {
                    daemon.gui.is_running().await
                } else {
                    false
                };
                for notice in told {
                    if notice.only_without_app && app_open {
                        continue;
                    }
                    show(&proxy, &mut shown, notice).await;
                }
            }
            signal = actions.next() => {
                let Some(signal) = signal else { return };
                let Ok(args) = signal.args() else { continue };
                let port_id = shown.ids.get(&NoticeKind::Port).copied();
                let wifi_id = shown.ids.get(&NoticeKind::OpenWifi).copied();
                if Some(*args.id()) == port_id && args.action_key() == COPY_PORT
                    && let Some(port) = shown.port
                {
                    // Apart from the loop: a Klipper that does not answer
                    // must not stop the notices.
                    tokio::spawn(copy_port(conn.clone(), port));
                } else if Some(*args.id()) == wifi_id && args.action_key() == CONNECT {
                    // The same guarded `Connect` as the tray's, apart from
                    // the loop.
                    tokio::spawn(crate::wifi::connect_default(Arc::clone(&daemon)));
                }
            }
        }
    }
}

async fn show(proxy: &NotificationsProxy<'_>, shown: &mut Shown, notice: Notice) {
    let replaces = shown.ids.get(&notice.kind).copied().unwrap_or(0);
    let actions: Vec<&str> = notice
        .actions
        .iter()
        .flat_map(|(key, label)| [*key, label.as_str()])
        .collect();
    let hints = HashMap::from([("desktop-entry", Variant::from(APP_ID))]);
    let sent = tokio::time::timeout(
        NOTIFY_WAIT,
        proxy.notify(
            "Velia",
            replaces,
            APP_ID,
            &notice.title,
            &notice.body,
            &actions,
            hints,
            -1,
        ),
    )
    .await;
    match sent {
        Ok(Ok(id)) => {
            shown.ids.insert(notice.kind, id);
            if notice.kind == NoticeKind::Port {
                shown.port = notice.port;
            }
        }
        Ok(Err(e)) => tracing::debug!("cannot show a notification: {e}"),
        Err(_) => tracing::debug!("the notification server did not answer"),
    }
}

/// Puts the port number on the clipboard through Klipper. Without it, a
/// line in the log; the number stays out of the log.
async fn copy_port(conn: zbus::Connection, port: u16) {
    let copied = async {
        KlipperProxy::new(&conn)
            .await?
            .set_clipboard_contents(&port.to_string())
            .await
    };
    match tokio::time::timeout(NOTIFY_WAIT, copied).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => tracing::debug!("cannot copy the port number: {e}"),
        Err(_) => tracing::debug!("the clipboard service did not answer"),
    }
}

#[cfg(test)]
mod tests {
    use velia_core::settings::Settings;
    use velia_dbus::session_state;

    use super::*;
    use crate::ConnectionDetails;

    fn details(server: &str, port: Option<u16>) -> ConnectionDetails {
        ConnectionDetails {
            server: server.to_string(),
            country: None,
            entry_ip: None,
            interface: "velia0".to_string(),
            protocol: "wireguard".to_string(),
            since: None,
            certificate_expires: None,
            smart: None,
            profile: None,
            agent_state: None,
            forwarded_port: port,
            netshield: None,
            next_attempt: None,
            attempt: None,
            ipv6_blocked: None,
            exit_ip: Some("203.0.113.9".to_string()),
            entry_country: None,
            city: None,
            features: None,
            load: None,
            state: None,
            city_name: None,
        }
    }

    /// A daemon that runs: signed in, and its protection known.
    fn base() -> DaemonState {
        DaemonState {
            session_state: session_state::LOGGED_IN,
            helper_state: helper_state::READY,
            ..DaemonState::default()
        }
    }

    fn kinds(before: &DaemonState, after: &DaemonState) -> Vec<NoticeKind> {
        notices(before, after).into_iter().map(|n| n.kind).collect()
    }

    #[test]
    fn connected_is_told_once_on_the_change() {
        let connected = DaemonState {
            connection_state: connection_state::CONNECTED,
            connection: Some(details("CH#1", None)),
            ..base()
        };
        let told = notices(&base(), &connected);
        assert_eq!(told.len(), 1);
        assert_eq!(told[0].title, "Protected");
        assert_eq!(told[0].body, "Connected to CH#1.");
        assert!(told[0].only_without_app);
        assert!(kinds(&connected, &connected).is_empty());
    }

    #[test]
    fn nothing_tells_the_users_address() {
        let connected = DaemonState {
            connection_state: connection_state::CONNECTED,
            connection: Some(details("CH#1", Some(1))),
            ..base()
        };
        for notice in notices(&base(), &connected) {
            assert!(!notice.body.contains("203.0.113.9"));
        }
    }

    #[test]
    fn tunnel_lost_needs_both_the_state_and_the_code() {
        let lost = DaemonState {
            connection_state: connection_state::RECONNECTING,
            last_error: (last_error::TUNNEL_LOST.into(), "gone".into()),
            ..base()
        };
        assert_eq!(kinds(&base(), &lost), [NoticeKind::TunnelLost]);
        // The code comes first, the state after: told when both hold.
        let code_only = DaemonState {
            last_error: lost.last_error.clone(),
            ..base()
        };
        assert!(kinds(&base(), &code_only).is_empty());
        assert_eq!(kinds(&code_only, &lost), [NoticeKind::TunnelLost]);
        assert!(kinds(&lost, &lost).is_empty());
    }

    #[test]
    fn only_new_codes_other_than_the_quiet_ones_are_errors() {
        let with = |code: &str| DaemonState {
            last_error: (code.into(), "message".into()),
            ..base()
        };
        assert_eq!(kinds(&base(), &with("no-server")), [NoticeKind::Error]);
        assert!(kinds(&base(), &with("settings")).is_empty());
        assert!(kinds(&with("no-server"), &base()).is_empty());
        assert!(kinds(&with("no-server"), &with("no-server")).is_empty());
        // The same code with another message is a new failure.
        let other = DaemonState {
            last_error: ("no-server".into(), "other".into()),
            ..base()
        };
        assert_eq!(kinds(&with("no-server"), &other), [NoticeKind::Error]);
        let told = notices(&base(), &with("api"));
        assert_eq!(
            (told[0].title.as_str(), told[0].body.as_str()),
            ("Velia", "message")
        );
    }

    #[test]
    fn the_kill_switch_is_told_for_advanced_only() {
        let active = |mode| DaemonState {
            kill_switch_active: true,
            settings: Arc::new(Settings {
                kill_switch: mode,
                ..Settings::default()
            }),
            ..base()
        };
        assert_eq!(
            kinds(&base(), &active(KillSwitchMode::Advanced)),
            [NoticeKind::KillSwitch]
        );
        assert!(kinds(&base(), &active(KillSwitchMode::Standard)).is_empty());
        // Already active: not news.
        assert!(
            kinds(
                &active(KillSwitchMode::Advanced),
                &active(KillSwitchMode::Advanced)
            )
            .is_empty()
        );
        // Not from `disconnected`.
        let connecting = DaemonState {
            connection_state: connection_state::CONNECTING,
            ..active(KillSwitchMode::Advanced)
        };
        assert!(kinds(&base(), &connecting).is_empty());
    }

    #[test]
    fn a_disconnect_with_the_advanced_kill_switch_blocking_is_told() {
        let state = |mode, connection, active| DaemonState {
            connection_state: connection,
            kill_switch_active: active,
            settings: Arc::new(Settings {
                kill_switch: mode,
                ..Settings::default()
            }),
            ..base()
        };
        use connection_state::{CONNECTED, DISCONNECTED};
        let connected = state(KillSwitchMode::Advanced, CONNECTED, true);
        // The user's Disconnect: the kill switch was already on and goes on blocking.
        assert_eq!(
            kinds(
                &connected,
                &state(KillSwitchMode::Advanced, DISCONNECTED, true)
            ),
            [NoticeKind::KillSwitch]
        );
        // Nothing blocks after it: not told.
        assert!(
            kinds(
                &connected,
                &state(KillSwitchMode::Advanced, DISCONNECTED, false)
            )
            .is_empty()
        );
        // The standard kill switch lets go on a Disconnect: not told either.
        let standard = state(KillSwitchMode::Standard, CONNECTED, true);
        assert!(
            kinds(
                &standard,
                &state(KillSwitchMode::Standard, DISCONNECTED, true)
            )
            .is_empty()
        );
    }

    #[test]
    fn markup_in_a_server_or_a_message_is_escaped() {
        let connected = DaemonState {
            connection_state: connection_state::CONNECTED,
            connection: Some(details("<b>A&B</b>", None)),
            ..base()
        };
        assert_eq!(
            notices(&base(), &connected)[0].body,
            "Connected to &lt;b&gt;A&amp;B&lt;/b&gt;."
        );
        let failed = DaemonState {
            last_error: ("api".into(), "a <img src=x> & b".into()),
            ..base()
        };
        assert_eq!(
            notices(&base(), &failed)[0].body,
            "a &lt;img src=x&gt; &amp; b"
        );
        // Already escaped text is escaped again: it is text, not markup.
        assert_eq!(escape_markup("&amp;"), "&amp;amp;");
    }

    #[test]
    fn the_port_is_told_when_it_changes_with_the_copy_action() {
        let with = |port| DaemonState {
            connection_state: connection_state::CONNECTED,
            connection: Some(details("CH#1", port)),
            ..base()
        };
        let told = notices(&with(None), &with(Some(51820)));
        assert_eq!(told.len(), 1);
        assert_eq!(told[0].kind, NoticeKind::Port);
        assert_eq!(told[0].title, "Port forwarding");
        assert_eq!(told[0].body, "Port 51820 is forwarded to this computer.");
        assert_eq!(
            told[0].actions,
            [("copy-port", "Copy port number".to_string())]
        );
        assert_eq!(told[0].port, Some(51820));
        assert!(!told[0].only_without_app);
        assert!(kinds(&with(Some(51820)), &with(Some(51820))).is_empty());
        assert_eq!(
            kinds(&with(Some(51820)), &with(Some(1))),
            [NoticeKind::Port]
        );
        assert!(kinds(&with(Some(51820)), &with(None)).is_empty());
    }

    fn with_settings(state: DaemonState, change: impl FnOnce(&mut Settings)) -> DaemonState {
        let mut settings = Settings::clone(&state.settings);
        change(&mut settings);
        DaemonState {
            settings: Arc::new(settings),
            ..state
        }
    }

    #[test]
    fn debug_never_shows_the_body() {
        let told = notices(&base(), &on_wifi("Secret-Name", false, base()));
        assert!(!format!("{told:?}").contains("Secret-Name"));
    }

    #[test]
    fn the_notifications_setting_silences_status_and_errors_only() {
        let off = |state| with_settings(state, |s| s.notifications = false);
        let connected = DaemonState {
            connection_state: connection_state::CONNECTED,
            connection: Some(details("CH#1", Some(7))),
            ..base()
        };
        assert_eq!(
            kinds(&off(base()), &off(connected.clone())),
            [NoticeKind::Port]
        );
        let lost = DaemonState {
            connection_state: connection_state::RECONNECTING,
            last_error: (last_error::TUNNEL_LOST.into(), "gone".into()),
            ..base()
        };
        assert!(kinds(&off(base()), &off(lost)).is_empty());
        let failed = DaemonState {
            last_error: ("api".into(), "message".into()),
            ..base()
        };
        assert!(kinds(&off(base()), &off(failed)).is_empty());
        // The kill switch is a warning: told whatever the setting.
        let blocked = |state: DaemonState| {
            with_settings(
                DaemonState {
                    kill_switch_active: true,
                    ..state
                },
                |s| s.kill_switch = KillSwitchMode::Advanced,
            )
        };
        assert_eq!(
            kinds(&off(base()), &off(blocked(base()))),
            [NoticeKind::KillSwitch]
        );
    }

    #[test]
    fn the_port_setting_silences_the_port_only() {
        let off = |state| with_settings(state, |s| s.port_notifications = false);
        let with = |port| DaemonState {
            connection_state: connection_state::CONNECTED,
            connection: Some(details("CH#1", port)),
            ..base()
        };
        assert!(kinds(&off(with(None)), &off(with(Some(51820)))).is_empty());
        assert_eq!(kinds(&with(None), &with(Some(51820))), [NoticeKind::Port]);
    }

    #[test]
    fn the_kill_switch_is_never_told_as_the_first_protection_at_start() {
        let blocked = |helper| DaemonState {
            kill_switch_active: true,
            helper_state: helper,
            settings: Arc::new(Settings {
                kill_switch: KillSwitchMode::Advanced,
                ..Settings::default()
            }),
            ..base()
        };
        let start = DaemonState {
            helper_state: helper_state::UNKNOWN,
            ..base()
        };
        // The first state of the protection arrives with the block.
        assert!(kinds(&start, &blocked(helper_state::READY)).is_empty());
        // The same change on a daemon that knew its protection: told.
        assert_eq!(
            kinds(&base(), &blocked(helper_state::READY)),
            [NoticeKind::KillSwitch]
        );
    }

    fn on_wifi(ssid: &str, secure: bool, state: DaemonState) -> DaemonState {
        DaemonState {
            wifi: Some(crate::state::WifiShown {
                ssid: ssid.to_string(),
                secure,
            }),
            ..state
        }
    }

    #[test]
    fn an_open_network_is_told_on_entering_it() {
        let told = notices(&base(), &on_wifi("Caf\u{e9} <&>", false, base()));
        assert_eq!(told.len(), 1);
        assert_eq!(told[0].kind, NoticeKind::OpenWifi);
        assert_eq!(told[0].title, "Unsecured Wi-Fi");
        assert_eq!(
            told[0].body,
            "\"Caf\u{e9} &lt;&amp;&gt;\" is an open network. Connect to VPN to protect your traffic."
        );
        assert_eq!(told[0].actions, [("connect", "Connect".to_string())]);
        assert!(!told[0].only_without_app);
        // Not again for the same network, nor for a secure one.
        let open = on_wifi("Cafe", false, base());
        assert!(kinds(&open, &open).is_empty());
        assert!(kinds(&base(), &on_wifi("Cafe", true, base())).is_empty());
        // Another network is a new entry.
        assert_eq!(
            kinds(&open, &on_wifi("Hotel", false, base())),
            [NoticeKind::OpenWifi]
        );
        // The setting `Notifications` does not silence it; its own does.
        let quiet = |state| with_settings(state, |s| s.notifications = false);
        assert_eq!(
            kinds(&quiet(base()), &quiet(on_wifi("Cafe", false, base()))),
            [NoticeKind::OpenWifi]
        );
        let off = |state| with_settings(state, |s| s.open_wifi_warning = false);
        assert!(kinds(&off(base()), &off(on_wifi("Cafe", false, base()))).is_empty());
        // Signing in on an open network counts as entering it.
        let signed_out = DaemonState {
            session_state: session_state::LOGGED_OUT,
            ..on_wifi("Cafe", false, base())
        };
        assert_eq!(
            kinds(&signed_out, &on_wifi("Cafe", false, base())),
            [NoticeKind::OpenWifi]
        );
        assert!(kinds(&base(), &signed_out).is_empty());
    }
}
