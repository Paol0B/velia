//! The texts `velia-cli` prints on stdout. The VM gate reads them.

use std::fmt::Write;

use velia_dbus::{connection_state, last_error};

use crate::daemon::{
    CliError, CountryRow, ProfileRow, ProfileTarget, ProfileView, ServerRow, SettingsView, Status,
};

const FEATURE_SECURE_CORE: u32 = 1;
const FEATURE_TOR: u32 = 2;
const FEATURE_P2P: u32 = 4;
const TIER_PLUS: u32 = 2;

/// One line per known field, without a final newline. `now` is Unix time in
/// seconds.
pub fn status_text(s: &Status, now: u64) -> String {
    let mut out = String::new();
    let saved = if s.session_persistent { "yes" } else { "no" };
    let _ = writeln!(out, "Session: {}", s.session_state);
    let _ = writeln!(out, "Account: {}", s.account_name);
    let _ = writeln!(out, "Session saved: {saved}");
    let _ = write!(out, "Connection: {}", s.connection_state);
    if let Some(server) = &s.server {
        match &s.country {
            Some(country) => {
                let _ = write!(out, "\nServer: {server} ({country})");
            }
            None => {
                let _ = write!(out, "\nServer: {server}");
            }
        }
    }
    if let Some(since) = s.since {
        let secs = now.saturating_sub(since);
        let _ = write!(
            out,
            "\nConnected for: {}h {}m {}s",
            secs / 3600,
            secs % 3600 / 60,
            secs % 60
        );
    }
    if let Some(protocol) = &s.protocol {
        let smart = if s.smart { " (Smart)" } else { "" };
        let _ = write!(out, "\nProtocol: {protocol}{smart}");
    }
    if let Some(name) = &s.profile_name {
        let _ = write!(out, "\nProfile: {name}");
    }
    if let Some(agent) = &s.agent_state {
        let _ = write!(out, "\nAgent: {agent}");
    }
    if let Some(level) = s.netshield {
        let _ = write!(out, "\nNetShield: {level}");
    }
    if let Some(port) = s.forwarded_port {
        let _ = write!(out, "\nForwarded port: {port}");
    }
    if let Some(next) = s.next_attempt {
        let _ = write!(out, "\nNext attempt in: {}s", next.saturating_sub(now));
    }
    // Only the free plan changes server, and only while connected.
    if s.max_tier == 0 && s.connection_state == connection_state::CONNECTED {
        if s.change_server_at <= now {
            out.push_str("\nChange server: now");
        } else {
            let _ = write!(out, "\nChange server: in {}s", s.change_server_at - now);
        }
    }
    if let Some((code, message)) = &s.last_error {
        // `settings` tells about the settings themselves (a hand edit kept
        // aside, a setting that needs another): the operation worked.
        let label = if code == last_error::SETTINGS {
            "Notice"
        } else {
            "Last error"
        };
        let _ = write!(out, "\n{label}: {code}: {message}");
    }
    let _ = write!(out, "\nKill switch: {}", kill_switch_text(s));
    if s.ipv6_blocked {
        out.push_str("\nIPv6: blocked");
    }
    if !matches!(s.helper_state.as_str(), "" | "ready" | "unknown") {
        let _ = write!(out, "\nHelper: {}", s.helper_state);
    }
    out
}

/// `off`, or the mode and whether the rules are in place. A mode that is
/// off while the rules stand (left by another user, or by a failed disable)
/// reads `off, blocking`.
fn kill_switch_text(s: &Status) -> String {
    match (s.kill_switch.as_str(), s.kill_switch_active) {
        ("off", false) => "off".into(),
        (mode, true) => format!("{mode}, blocking"),
        (mode, false) => format!("{mode}, not blocking"),
    }
}

/// The line `velia-cli` prints on stderr for a failure; `None` when the
/// command printed it already.
pub fn failure_text(e: &CliError) -> Option<String> {
    match e.name.as_str() {
        "unreachable" => Some(format!("velia-daemon is not reachable: {}", e.message)),
        "NotSupported" => Some(format!("Stealth is not available: {}", e.message)),
        "NotAuthorized" => Some(format!("Not authorized: {}", e.message)),
        "SecurityKeyOnly" => Some(e.message.clone()),
        // `connect` already printed `Connection failed: ...`.
        "" => None,
        _ => Some(format!("velia-cli: {e}")),
    }
}

/// The four lines of `split list`, without a final newline.
pub fn split_list_text(s: &SettingsView) -> String {
    let line = |label: &str, items: &[String]| {
        if items.is_empty() {
            format!("{label}: -")
        } else {
            format!("{label}: {}", items.join(", "))
        }
    };
    [
        line("exclude apps", &s.split_exclude_apps),
        line("exclude ips", &s.split_exclude_ips),
        line("include apps", &s.split_include_apps),
        line("include ips", &s.split_include_ips),
    ]
    .join("\n")
}

pub fn on_off(on: bool) -> &'static str {
    if on { "on" } else { "off" }
}

fn list_or_none(items: &[String]) -> String {
    if items.is_empty() {
        "none".into()
    } else {
        items.join(",")
    }
}

/// One line per setting, without a final newline.
pub fn settings_text(s: &SettingsView) -> String {
    [
        format!("protocol: {}", s.protocol),
        format!("netshield: {}", s.netshield),
        format!("vpn-accelerator: {}", on_off(s.vpn_accelerator)),
        format!("moderate-nat: {}", on_off(s.moderate_nat)),
        format!("port-forwarding: {}", on_off(s.port_forwarding)),
        format!("ipv6: {}", on_off(s.ipv6)),
        format!("custom-dns: {}", list_or_none(&s.custom_dns)),
        format!("alternative-routing: {}", on_off(s.alternative_routing)),
        format!(
            "excluded-locations: {}",
            list_or_none(&s.excluded_locations)
        ),
        format!("kill-switch: {}", s.kill_switch),
        format!("allow-lan: {}", on_off(s.allow_lan)),
        format!("split-tunneling: {}", s.split_tunneling),
        format!("default-connection: {}", s.default_connection),
        format!("auto-connect: {}", on_off(s.auto_connect)),
        format!("open-window-at-login: {}", on_off(s.open_window_at_login)),
        format!("notifications: {}", on_off(s.notifications)),
        format!("port-notifications: {}", on_off(s.port_notifications)),
        format!("open-wifi-warning: {}", on_off(s.open_wifi_warning)),
        format!(
            "connect-on-untrusted-wifi: {}",
            on_off(s.connect_on_untrusted_wifi)
        ),
        format!("trusted-networks: {}", list_or_none(&s.trusted_networks)),
    ]
    .join("\n")
}

/// `fastest`, `CH`, `US/Miami`, `CH#1` or `random`, and ` [feature]`.
pub fn target_text(t: &ProfileTarget) -> String {
    let mut text = if let Some(server) = &t.server {
        server.clone()
    } else if t.random {
        "random".into()
    } else if let Some(country) = &t.country {
        match &t.city {
            Some(city) => format!("{country}/{city}"),
            None => country.clone(),
        }
    } else {
        "fastest".into()
    };
    if let Some(feature) = &t.feature {
        let _ = write!(text, " [{feature}]");
    }
    text
}

/// What `profile show` prints, without a final newline.
pub fn profile_detail_text(p: &ProfileView) -> String {
    let mut text = format!(
        "Id: {}\nName: {}\nCategory: {}\nColor: {}\nTarget: {}",
        p.id,
        p.name,
        p.category,
        p.color,
        target_text(&p.target)
    );
    if !p.settings.is_empty() {
        text.push_str("\nSettings:");
        for (name, value) in &p.settings {
            let _ = write!(text, "\n  {name}: {value}");
        }
    }
    if let Some(open) = &p.open {
        let _ = write!(text, "\nOpen: {open}");
    }
    text
}

pub fn profiles_text(rows: &[ProfileRow]) -> String {
    rows.iter()
        .map(|r| format!("{}  {}  {}", r.id, r.name, r.target))
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn countries_text(rows: &[CountryRow]) -> String {
    rows.iter()
        .map(|r| {
            format!(
                "{}  {} servers, {} available",
                r.code, r.servers, r.available
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn servers_text(rows: &[ServerRow]) -> String {
    rows.iter()
        .map(|r| {
            let mut line = format!("{}  load {}%", r.name, r.load);
            let labels = [
                (r.features & FEATURE_P2P != 0, "[P2P]"),
                (r.features & FEATURE_TOR != 0, "[TOR]"),
                (r.features & FEATURE_SECURE_CORE != 0, "[SC]"),
                (r.tier >= TIER_PLUS, "[Plus]"),
            ];
            let labels: Vec<_> = labels
                .into_iter()
                .filter_map(|(on, label)| on.then_some(label))
                .collect();
            if !labels.is_empty() {
                line.push_str("  ");
                line.push_str(&labels.join(" "));
            }
            line
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status() -> Status {
        Status {
            session_state: "logged-in".into(),
            account_name: "alice".into(),
            session_persistent: true,
            connection_state: "connected".into(),
            server: Some("CH#1".into()),
            country: Some("CH".into()),
            since: Some(1_000),
            last_error: Some(("tunnel-lost".into(), "the tunnel went down".into())),
            daemon_version: "0.1.0".into(),
            protocol: None,
            smart: false,
            profile_name: None,
            agent_state: None,
            netshield: None,
            forwarded_port: None,
            next_attempt: None,
            max_tier: 2,
            change_server_at: 0,
            kill_switch: "off".into(),
            kill_switch_active: false,
            ipv6_blocked: false,
            helper_state: "unknown".into(),
        }
    }

    fn full_status() -> Status {
        Status {
            protocol: Some("wireguard".into()),
            smart: true,
            profile_name: Some("Work".into()),
            agent_state: Some("connected".into()),
            netshield: Some(2),
            forwarded_port: Some(40_000),
            next_attempt: Some(1_000 + 3_723 + 7),
            max_tier: 0,
            change_server_at: 1_000 + 3_723 + 90,
            ..status()
        }
    }

    #[test]
    fn status_output_features() {
        assert_eq!(
            status_text(&full_status(), 1_000 + 3_723),
            "Session: logged-in\nAccount: alice\nSession saved: yes\n\
             Connection: connected\nServer: CH#1 (CH)\nConnected for: 1h 2m 3s\n\
             Protocol: wireguard (Smart)\nProfile: Work\nAgent: connected\n\
             NetShield: 2\nForwarded port: 40000\nNext attempt in: 7s\n\
             Change server: in 90s\n\
             Last error: tunnel-lost: the tunnel went down\nKill switch: off"
        );
        let text = |f: &dyn Fn(&mut Status)| {
            let mut s = full_status();
            f(&mut s);
            status_text(&s, 1_000 + 3_723)
        };
        // Not Smart.
        assert!(text(&|s| s.smart = false).contains("Protocol: wireguard\n"));
        // At or before now: allowed now, never a negative wait.
        assert!(text(&|s| s.change_server_at = 1_000).contains("Change server: now"));
        assert!(text(&|s| s.change_server_at = 1_000 + 3_723).contains("Change server: now"));
        // Free plan, no change yet: allowed.
        assert!(text(&|s| s.change_server_at = 0).contains("Change server: now"));
        // Paid or unknown plan: no line, whatever the time.
        assert!(!text(&|s| s.max_tier = 2).contains("Change server"));
        assert!(!text(&|s| s.max_tier = 3).contains("Change server"));
        assert!(!text(&|s| s.max_tier = -1).contains("Change server"));
        // Not connected: no line.
        assert!(!text(&|s| s.connection_state = "reconnecting".into()).contains("Change server"));
        // A next attempt in the past is 0 s, not a wrap-around.
        assert!(text(&|s| s.next_attempt = Some(5)).contains("Next attempt in: 0s"));
        // Nothing known, nothing printed.
        let mut s = status();
        s.max_tier = -1;
        let plain = status_text(&s, 1_000 + 3_723);
        for label in [
            "Protocol:",
            "Profile:",
            "Agent:",
            "NetShield:",
            "Forwarded port:",
            "Next attempt",
            "Change server",
        ] {
            assert!(!plain.contains(label), "{label} in {plain}");
        }
    }

    #[test]
    fn settings_output_format() {
        let mut s = SettingsView {
            protocol: "smart".into(),
            netshield: 2,
            vpn_accelerator: true,
            moderate_nat: false,
            port_forwarding: false,
            ipv6: true,
            custom_dns: vec![],
            alternative_routing: true,
            excluded_locations: vec![],
            kill_switch: "standard".into(),
            allow_lan: true,
            split_tunneling: "off".into(),
            split_exclude_apps: vec![],
            split_exclude_ips: vec![],
            split_include_apps: vec![],
            split_include_ips: vec![],
            default_connection: "fastest".into(),
            auto_connect: false,
            open_window_at_login: false,
            notifications: true,
            port_notifications: true,
            open_wifi_warning: true,
            connect_on_untrusted_wifi: false,
            trusted_networks: vec![],
        };
        assert_eq!(
            settings_text(&s),
            "protocol: smart\nnetshield: 2\nvpn-accelerator: on\nmoderate-nat: off\n\
             port-forwarding: off\nipv6: on\ncustom-dns: none\nalternative-routing: on\n\
             excluded-locations: none\nkill-switch: standard\nallow-lan: on\n\
             split-tunneling: off\ndefault-connection: fastest\nauto-connect: off\n\
             open-window-at-login: off\nnotifications: on\nport-notifications: on\n\
             open-wifi-warning: on\nconnect-on-untrusted-wifi: off\ntrusted-networks: none"
        );
        assert_eq!(
            split_list_text(&s),
            "exclude apps: -\nexclude ips: -\ninclude apps: -\ninclude ips: -"
        );
        s.split_exclude_apps = vec!["firefox".into(), "org.kde.konsole".into()];
        s.split_include_ips = vec!["10.0.0.0/8".into()];
        assert_eq!(
            split_list_text(&s),
            "exclude apps: firefox, org.kde.konsole\nexclude ips: -\n\
             include apps: -\ninclude ips: 10.0.0.0/8"
        );
        s.custom_dns = vec!["1.1.1.1".into(), "9.9.9.9".into()];
        s.excluded_locations = vec!["US/Miami".into(), "RU".into()];
        s.port_forwarding = true;
        let text = settings_text(&s);
        assert!(text.contains("port-forwarding: on\n"), "{text}");
        assert!(text.contains("custom-dns: 1.1.1.1,9.9.9.9\n"), "{text}");
        assert!(text.contains("excluded-locations: US/Miami,RU\n"), "{text}");
    }

    #[test]
    fn settings_output_all_keys() {
        let s = SettingsView {
            protocol: "smart".into(),
            netshield: 2,
            vpn_accelerator: true,
            moderate_nat: false,
            port_forwarding: false,
            ipv6: true,
            custom_dns: vec![],
            alternative_routing: true,
            excluded_locations: vec![],
            kill_switch: "off".into(),
            allow_lan: true,
            split_tunneling: "off".into(),
            split_exclude_apps: vec![],
            split_exclude_ips: vec![],
            split_include_apps: vec![],
            split_include_ips: vec![],
            default_connection: "US (New York)".into(),
            auto_connect: true,
            open_window_at_login: true,
            notifications: false,
            port_notifications: false,
            open_wifi_warning: false,
            connect_on_untrusted_wifi: true,
            trusted_networks: vec!["Casa".into(), "Ufficio".into()],
        };
        let text = settings_text(&s);
        let lines: Vec<&str> = text.lines().skip(12).collect();
        assert_eq!(
            lines,
            [
                "default-connection: US (New York)",
                "auto-connect: on",
                "open-window-at-login: on",
                "notifications: off",
                "port-notifications: off",
                "open-wifi-warning: off",
                "connect-on-untrusted-wifi: on",
                "trusted-networks: Casa,Ufficio",
            ]
        );
    }

    #[test]
    fn target_text_forms() {
        let t = |f: &dyn Fn(&mut ProfileTarget)| {
            let mut t = ProfileTarget::default();
            f(&mut t);
            target_text(&t)
        };
        assert_eq!(t(&|_| {}), "fastest");
        assert_eq!(t(&|t| t.country = Some("CH".into())), "CH");
        assert_eq!(
            t(&|t| {
                t.country = Some("US".into());
                t.city = Some("Miami".into());
            }),
            "US/Miami"
        );
        assert_eq!(t(&|t| t.server = Some("CH#1".into())), "CH#1");
        assert_eq!(t(&|t| t.random = true), "random");
        assert_eq!(t(&|t| t.feature = Some("p2p".into())), "fastest [p2p]");
        assert_eq!(
            t(&|t| {
                t.country = Some("CH".into());
                t.feature = Some("secure-core".into());
            }),
            "CH [secure-core]"
        );
        assert_eq!(
            t(&|t| {
                t.random = true;
                t.feature = Some("tor".into());
            }),
            "random [tor]"
        );
    }

    #[test]
    fn profile_detail_format() {
        let view = ProfileView {
            id: "p-1".into(),
            name: "Work".into(),
            category: "speed".into(),
            color: "purple".into(),
            target: ProfileTarget {
                country: Some("CH".into()),
                ..ProfileTarget::default()
            },
            settings: vec![
                ("protocol".into(), "wireguard".into()),
                ("moderate-nat".into(), "on".into()),
            ],
            open: Some("https://example.org".into()),
        };
        assert_eq!(
            profile_detail_text(&view),
            "Id: p-1\nName: Work\nCategory: speed\nColor: purple\nTarget: CH\n\
             Settings:\n  protocol: wireguard\n  moderate-nat: on\nOpen: https://example.org"
        );
    }

    #[test]
    fn profiles_output_format() {
        let row = |id: &str, name: &str, target: &str| ProfileRow {
            id: id.into(),
            name: name.into(),
            target: target.into(),
        };
        assert_eq!(
            profiles_text(&[
                row("p-1", "Fast", "fastest"),
                row("p-2", "Swiss", "CH [p2p]"),
            ]),
            "p-1  Fast  fastest\np-2  Swiss  CH [p2p]"
        );
        assert_eq!(profiles_text(&[]), "");
    }

    #[test]
    fn status_output_format() {
        assert_eq!(
            status_text(&status(), 1_000 + 3_723),
            "Session: logged-in\nAccount: alice\nSession saved: yes\n\
             Connection: connected\nServer: CH#1 (CH)\nConnected for: 1h 2m 3s\n\
             Last error: tunnel-lost: the tunnel went down\nKill switch: off"
        );
        let mut s = status();
        s.country = None;
        s.since = None;
        s.last_error = None;
        s.session_persistent = false;
        assert_eq!(
            status_text(&s, 5),
            "Session: logged-in\nAccount: alice\nSession saved: no\n\
             Connection: connected\nServer: CH#1\nKill switch: off"
        );
        s.server = None;
        s.connection_state = "disconnected".into();
        assert_eq!(
            status_text(&s, 5),
            "Session: logged-in\nAccount: alice\nSession saved: no\nConnection: disconnected\n\
             Kill switch: off"
        );
    }

    #[test]
    fn a_settings_code_is_a_notice_not_an_error() {
        let mut s = status();
        s.last_error = Some((
            "settings".into(),
            "settings.toml was not valid: kept aside as settings.toml.bad".into(),
        ));
        let text = status_text(&s, 1_000 + 3_723);
        assert!(
            text.contains(
                "\nNotice: settings: settings.toml was not valid: kept aside as settings.toml.bad\n"
            ),
            "{text}"
        );
        assert!(!text.contains("Last error"), "{text}");
        // Every other code stays an error.
        s.last_error = Some(("helper".into(), "velia-helper is missing".into()));
        assert!(status_text(&s, 5).contains("\nLast error: helper: velia-helper is missing\n"));
    }

    fn kill_switch_lines(f: &dyn Fn(&mut Status)) -> String {
        let mut s = status();
        s.last_error = None;
        f(&mut s);
        let text = status_text(&s, 5);
        text.lines()
            .skip_while(|l| !l.starts_with("Kill switch"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn kill_switch_line_off() {
        assert_eq!(kill_switch_lines(&|_| {}), "Kill switch: off");
    }

    #[test]
    fn kill_switch_line_standard_blocking() {
        let line = kill_switch_lines(&|s| {
            s.kill_switch = "standard".into();
            s.kill_switch_active = true;
        });
        assert_eq!(line, "Kill switch: standard, blocking");
    }

    #[test]
    fn kill_switch_line_advanced_not_blocking() {
        let line = kill_switch_lines(&|s| s.kill_switch = "advanced".into());
        assert_eq!(line, "Kill switch: advanced, not blocking");
    }

    #[test]
    fn kill_switch_line_off_but_blocking() {
        let line = kill_switch_lines(&|s| s.kill_switch_active = true);
        assert_eq!(line, "Kill switch: off, blocking");
    }

    #[test]
    fn ipv6_line_when_blocked() {
        let line = kill_switch_lines(&|s| s.ipv6_blocked = true);
        assert_eq!(line, "Kill switch: off\nIPv6: blocked");
        assert!(!status_text(&status(), 5).contains("IPv6"));
    }

    #[test]
    fn helper_line_only_for_a_problem() {
        for state in ["unavailable", "not-authorized", "failed"] {
            let line = kill_switch_lines(&|s| s.helper_state = state.into());
            assert_eq!(line, format!("Kill switch: off\nHelper: {state}"));
        }
        for state in ["ready", "unknown", ""] {
            let line = kill_switch_lines(&|s| s.helper_state = state.into());
            assert_eq!(line, "Kill switch: off", "{state}");
        }
    }

    #[test]
    fn status_lines_come_in_order() {
        let line = kill_switch_lines(&|s| {
            s.kill_switch = "advanced".into();
            s.kill_switch_active = true;
            s.ipv6_blocked = true;
            s.helper_state = "failed".into();
        });
        assert_eq!(
            line,
            "Kill switch: advanced, blocking\nIPv6: blocked\nHelper: failed"
        );
    }

    #[test]
    fn failure_texts() {
        let e = |name: &str| CliError::new(name, "text");
        assert_eq!(
            failure_text(&e("NotAuthorized")).as_deref(),
            Some("Not authorized: text")
        );
        assert_eq!(
            failure_text(&e("Internal")).as_deref(),
            Some("velia-cli: Internal: text")
        );
        assert_eq!(failure_text(&e("")), None);
    }

    #[test]
    fn countries_output_format() {
        let rows = [
            CountryRow {
                code: "CH".into(),
                servers: 12,
                available: 10,
            },
            CountryRow {
                code: "DE".into(),
                servers: 3,
                available: 0,
            },
        ];
        assert_eq!(
            countries_text(&rows),
            "CH  12 servers, 10 available\nDE  3 servers, 0 available"
        );
    }

    #[test]
    fn servers_output_format() {
        let row = |name: &str, load, tier, features| ServerRow {
            name: name.into(),
            load,
            tier,
            features,
            available: true,
        };
        let rows = [
            row("CH#1", 12, 0, 0),
            row("CH#2", 40, 2, 4 | 2),
            row("CH-DE#1", 7, 2, 1 | 4),
        ];
        assert_eq!(
            servers_text(&rows),
            "CH#1  load 12%\nCH#2  load 40%  [P2P] [TOR] [Plus]\nCH-DE#1  load 7%  [P2P] [SC] [Plus]"
        );
    }
}
