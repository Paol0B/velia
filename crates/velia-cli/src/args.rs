//! Command line.

use std::collections::BTreeMap;
use std::net::IpAddr;

use clap::builder::{PossibleValuesParser, TypedValueParser};
use clap::error::ErrorKind;
use clap::{ArgGroup, Args, CommandFactory, Parser, Subcommand};
use velia_core::recents::TargetValue;
use velia_core::{ConnectTarget, CountryCode};

use velia_dbus::keys;

use crate::daemon::{ConnectOptions, ProfileDraft, SettingValue, SplitSide, setting_key};

const PROTOCOLS: [&str; 3] = ["smart", "wireguard", "stealth"];
const FEATURES: [&str; 3] = ["p2p", "secure-core", "tor"];
const KILL_SWITCH_MODES: [&str; 3] = ["off", "standard", "advanced"];
const SPLIT_MODES: [&str; 3] = ["off", "exclude", "include"];
const SPLIT_SIDES: [&str; 2] = ["exclude", "include"];

#[derive(Debug, Parser)]
#[command(name = "velia-cli", version, about = "Terminal client of velia-daemon")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

impl Cli {
    /// The rules clap cannot see, because they depend on what the target
    /// is: a server name takes no feature and no city.
    pub fn validate(self) -> Result<Self, clap::Error> {
        let problem = match &self.command {
            Command::Connect(c) => c.problem(),
            Command::Profile {
                action: ProfileAction::Add(add),
            } => add.problem(),
            _ => None,
        };
        match problem {
            Some(message) => Err(Cli::command().error(ErrorKind::ArgumentConflict, message)),
            None => Ok(self),
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Log in to Proton. The password is read without echo, or from stdin.
    Login {
        /// Proton username; asked for when missing.
        #[arg(long)]
        username: Option<String>,
        /// Read the password from the first line of stdin.
        #[arg(long)]
        password_stdin: bool,
    },
    /// Log out and delete the saved session.
    Logout,
    /// Show the session and the connection.
    Status,
    /// List the countries, or the servers of one country.
    Servers {
        /// Country code, such as CH.
        #[arg(value_parser = parse_country)]
        country: Option<CountryCode>,
    },
    /// Connect to the fastest server, a country (CH) or a server (CH#1).
    Connect(ConnectArgs),
    /// Disconnect.
    Disconnect,
    /// Connect again at once, with the saved settings.
    Reconnect,
    /// Connect to another free server (free plan).
    ChangeServer,
    /// Show what NetShield blocked.
    Netshield,
    /// Show the settings, or change them.
    Settings {
        #[command(subcommand)]
        action: Option<SettingsAction>,
    },
    /// List the connection profiles.
    Profiles,
    /// Show, add or remove a connection profile.
    Profile {
        #[command(subcommand)]
        action: ProfileAction,
    },
    /// Turn the kill switch off.
    ///
    /// To turn it on, run: settings set kill-switch standard (or advanced).
    KillSwitch {
        #[command(subcommand)]
        action: KillSwitchAction,
    },
    /// Add, remove or list the apps and addresses of split tunneling.
    Split {
        #[command(subcommand)]
        action: SplitAction,
    },
    /// Run a command in a scope of its own, so that split tunneling can
    /// recognise it.
    ///
    /// The command starts in a systemd scope named app-velia\x2dsplit-<random>.scope. Its
    /// app id is velia-split, which split tunneling counts as listed in both modes, with
    /// no list entry: in exclude mode the command goes outside the tunnel, in include
    /// mode through it. In exclude mode, while a tunnel is up, the command starts once
    /// split tunneling has taken its scope (2 s at most). The daemon is not needed, and
    /// split tunneling need not be on. Use -- to end the options of velia-cli:
    /// run -- firefox --private-window.
    Run {
        /// The program, looked up in PATH, and its arguments.
        #[arg(required = true, trailing_var_arg = true, value_name = "COMMAND")]
        command: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum KillSwitchAction {
    /// Turn the kill switch off. Another user's rules need an administrator password.
    Off,
}

#[derive(Debug, Subcommand)]
pub enum SplitAction {
    /// Add an app or an address range to the excluded or the included list.
    Add {
        /// The list.
        #[arg(value_parser = side_parser())]
        side: SplitSide,
        #[command(subcommand)]
        entry: SplitEntry,
    },
    /// Remove an app or an address range from the excluded or the included list.
    Remove {
        /// The list.
        #[arg(value_parser = side_parser())]
        side: SplitSide,
        #[command(subcommand)]
        entry: SplitEntry,
    },
    /// Show the four lists.
    List,
}

#[derive(Debug, Subcommand)]
pub enum SplitEntry {
    /// An application, by its desktop id, such as org.kde.konsole.
    App { id: String },
    /// An address range in CIDR form, such as 10.0.0.0/8.
    Ip { cidr: String },
}

fn side_parser() -> impl TypedValueParser<Value = SplitSide> {
    PossibleValuesParser::new(SPLIT_SIDES).map(|side| match side.as_str() {
        "exclude" => SplitSide::Exclude,
        _ => SplitSide::Include,
    })
}

#[derive(Debug, Args)]
#[command(group(ArgGroup::new("feature").args(["p2p", "secure_core", "tor"])))]
pub struct ConnectArgs {
    /// Country code (CH) or server name (CH#1); the fastest server when missing.
    #[arg(value_parser = parse_target)]
    pub target: Option<ConnectTarget>,
    /// A server in this city of the country.
    #[arg(long, requires = "target", conflicts_with = "random")]
    pub city: Option<String>,
    /// A server in this state of the country, such as --state "New York".
    #[arg(long, requires = "target", conflicts_with = "random")]
    pub state: Option<String>,
    /// Only P2P servers.
    #[arg(long)]
    pub p2p: bool,
    /// Only Secure Core servers.
    #[arg(long)]
    pub secure_core: bool,
    /// Only Tor servers.
    #[arg(long)]
    pub tor: bool,
    /// A server at random.
    #[arg(long, conflicts_with = "target")]
    pub random: bool,
    /// Protocol for this connection only.
    #[arg(long, value_parser = PROTOCOLS)]
    pub protocol: Option<String>,
    /// Id of a profile: it sets the target and the settings. Only --protocol
    /// can go with it.
    #[arg(
        long,
        conflicts_with_all = ["target", "city", "state", "p2p", "secure_core", "tor", "random"]
    )]
    pub profile: Option<String>,
}

impl ConnectArgs {
    fn problem(&self) -> Option<&'static str> {
        let server = matches!(self.target, Some(ConnectTarget::Server(_)));
        let country = matches!(self.target, Some(ConnectTarget::Country(_)));
        if self.city.is_some() && !country {
            Some("--city needs a country, such as: connect CH --city Zurich")
        } else if self.state.is_some() && !country {
            Some("--state needs a country, such as: connect US --state \"New York\"")
        } else if server && (self.p2p || self.secure_core || self.tor) {
            Some(
                "--p2p, --secure-core and --tor go with a country or the fastest server, not a server name",
            )
        } else {
            None
        }
    }

    pub fn options(&self) -> ConnectOptions {
        let feature = [
            (self.p2p, "p2p"),
            (self.secure_core, "secure-core"),
            (self.tor, "tor"),
        ]
        .into_iter()
        .find_map(|(on, name)| on.then(|| name.to_string()));
        ConnectOptions {
            target: self.target.clone(),
            city: self.city.clone(),
            state: self.state.clone(),
            feature,
            random: self.random,
            protocol: self.protocol.clone(),
            profile: self.profile.clone(),
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum SettingsAction {
    /// Change settings: protocol, netshield, vpn-accelerator, moderate-nat,
    /// port-forwarding, ipv6, alternative-routing, allow-lan, auto-connect,
    /// open-window-at-login, notifications, port-notifications,
    /// open-wifi-warning, connect-on-untrusted-wifi (on or off), custom-dns
    /// (addresses separated by commas, or none), kill-switch (off, standard
    /// or advanced), split-tunneling (off, exclude or include),
    /// default-connection (fastest, random, last, CH, US/Miami or CH#1) and
    /// trusted-networks (names separated by commas, or none).
    Set {
        /// KEY VALUE pairs.
        #[arg(required = true, num_args = 2.., value_name = "KEY VALUE")]
        pairs: Vec<String>,
    },
    /// Every setting back to its default; profiles and recents stay.
    Reset,
    /// Trust a Wi-Fi network: no automatic connection on it.
    Trust { ssid: String },
    /// No longer trust a Wi-Fi network.
    Distrust { ssid: String },
    /// Never choose this country (CH) or city (US/Miami).
    Exclude { place: String },
    /// Allow an excluded country or city again.
    Include { place: String },
}

#[derive(Debug, Subcommand)]
pub enum ProfileAction {
    /// Show one profile.
    Show { id: String },
    /// Remove a profile.
    Remove { id: String },
    /// Add a profile.
    Add(Box<ProfileAddArgs>),
}

#[derive(Debug, Args)]
pub struct ProfileAddArgs {
    #[arg(long)]
    name: String,
    #[arg(long, value_parser = parse_country, conflicts_with_all = ["server", "random"])]
    country: Option<CountryCode>,
    #[arg(long, requires = "country")]
    city: Option<String>,
    #[arg(long, value_parser = parse_server, conflicts_with = "random")]
    server: Option<String>,
    #[arg(long)]
    random: bool,
    #[arg(long, value_parser = FEATURES)]
    feature: Option<String>,
    #[arg(long, value_parser = PROTOCOLS)]
    protocol: Option<String>,
    #[arg(long, value_parser = clap::value_parser!(u32).range(0..=2))]
    netshield: Option<u32>,
    #[arg(long, value_parser = parse_on_off)]
    port_forwarding: Option<bool>,
    #[arg(long, value_parser = parse_on_off)]
    moderate_nat: Option<bool>,
    #[arg(long, value_parser = parse_on_off)]
    vpn_accelerator: Option<bool>,
    #[arg(long, conflicts_with = "open_app")]
    open_url: Option<String>,
    /// A desktop file id, such as org.example.App.desktop.
    #[arg(long)]
    open_app: Option<String>,
    /// Icon of the profile; `speed` when missing.
    #[arg(long)]
    category: Option<String>,
    /// Color of the profile; `purple` when missing.
    #[arg(long)]
    color: Option<String>,
}

impl ProfileAddArgs {
    fn problem(&self) -> Option<&'static str> {
        (self.server.is_some() && self.feature.is_some())
            .then_some("--feature goes with a country or the fastest server, not --server")
    }

    pub fn draft(&self) -> ProfileDraft {
        ProfileDraft {
            name: self.name.clone(),
            country: self.country.map(|c| c.as_str().to_string()),
            city: self.city.clone(),
            server: self.server.clone(),
            random: self.random,
            feature: self.feature.clone(),
            protocol: self.protocol.clone(),
            netshield: self.netshield,
            port_forwarding: self.port_forwarding,
            moderate_nat: self.moderate_nat,
            vpn_accelerator: self.vpn_accelerator,
            open_url: self.open_url.clone(),
            open_app: self.open_app.clone(),
            category: self.category.clone().unwrap_or_else(|| "speed".into()),
            color: self.color.clone().unwrap_or_else(|| "purple".into()),
        }
    }
}

fn parse_country(s: &str) -> Result<CountryCode, String> {
    s.parse::<CountryCode>().map_err(|e| e.to_string())
}

fn parse_target(s: &str) -> Result<ConnectTarget, String> {
    s.parse::<ConnectTarget>().map_err(|e| e.to_string())
}

fn parse_server(s: &str) -> Result<String, String> {
    match parse_target(s)? {
        ConnectTarget::Server(name) => Ok(name),
        _ => Err("expected a server name such as CH#1".into()),
    }
}

fn parse_on_off(s: &str) -> Result<bool, String> {
    match s {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => Err(format!("expected on or off, not {s:?}")),
    }
}

/// A setting of `settings set`: the key of `Settings` and the typed value.
pub fn parse_setting(key: &str, value: &str) -> Result<(&'static str, SettingValue), String> {
    let unknown = || format!("unknown setting {key:?}");
    let setting = setting_key(key).ok_or_else(unknown)?;
    let flag = || parse_on_off(value).map(SettingValue::Flag);
    let parsed = match setting {
        keys::PROTOCOL if PROTOCOLS.contains(&value) => SettingValue::Text(value.into()),
        keys::PROTOCOL => {
            return Err(format!(
                "protocol: expected smart, wireguard or stealth, not {value:?}"
            ));
        }
        keys::NET_SHIELD => match value {
            "0" | "1" | "2" => SettingValue::Level(value.parse().unwrap_or(0)),
            _ => return Err(format!("netshield: expected 0, 1 or 2, not {value:?}")),
        },
        keys::KILL_SWITCH if KILL_SWITCH_MODES.contains(&value) => SettingValue::Text(value.into()),
        keys::KILL_SWITCH => {
            return Err(format!(
                "kill-switch: expected off, standard or advanced, not {value:?}"
            ));
        }
        keys::SPLIT_TUNNELING if SPLIT_MODES.contains(&value) => SettingValue::Text(value.into()),
        keys::SPLIT_TUNNELING => {
            return Err(format!(
                "split-tunneling: expected off, exclude or include, not {value:?}"
            ));
        }
        keys::DEFAULT_CONNECTION => default_connection(value)?,
        keys::TRUSTED_NETWORKS if value == "none" => SettingValue::List(Vec::new()),
        keys::TRUSTED_NETWORKS => SettingValue::List(value.split(',').map(String::from).collect()),
        keys::CUSTOM_DNS if value == "none" => SettingValue::List(Vec::new()),
        keys::CUSTOM_DNS => {
            let addresses: Vec<&str> = value.split(',').collect();
            if let Some(bad) = addresses.iter().find(|a| a.parse::<IpAddr>().is_err()) {
                return Err(format!(
                    "custom-dns: {bad:?} is not an IP address (use none for no DNS server)"
                ));
            }
            SettingValue::List(addresses.into_iter().map(String::from).collect())
        }
        // Changed with `settings exclude` and `settings include`.
        keys::EXCLUDED_LOCATIONS => return Err(unknown()),
        _ => flag()?,
    };
    Ok((setting, parsed))
}

/// `default-connection`: `fastest`, `random`, `last`, a country (`CH`), a
/// city of a country (`US/Miami`) or a server (`CH#1`).
fn default_connection(value: &str) -> Result<SettingValue, String> {
    let entry = |key: &str, text: &str| (key.to_string(), TargetValue::Text(text.to_string()));
    let target: BTreeMap<String, TargetValue> = match value {
        "fastest" => BTreeMap::new(),
        "random" => BTreeMap::from([(keys::RANDOM.to_string(), TargetValue::Flag(true))]),
        "last" => BTreeMap::from([(keys::LAST.to_string(), TargetValue::Flag(true))]),
        _ => {
            let wrong = || {
                format!(
                    "default-connection: expected fastest, random, last, a country (CH), a city \
                     (US/Miami) or a server (CH#1), not {value:?}"
                )
            };
            match value.split_once('/') {
                Some((country, city)) if !city.is_empty() => {
                    let code: CountryCode = country.parse().map_err(|_| wrong())?;
                    BTreeMap::from([entry(keys::COUNTRY, code.as_str()), entry(keys::CITY, city)])
                }
                Some(_) => return Err(wrong()),
                None => match value.parse::<ConnectTarget>().map_err(|_| wrong())? {
                    ConnectTarget::Country(code) => {
                        BTreeMap::from([entry(keys::COUNTRY, code.as_str())])
                    }
                    ConnectTarget::Server(name) => BTreeMap::from([entry(keys::SERVER, &name)]),
                    ConnectTarget::Fastest => BTreeMap::new(),
                },
            }
        }
    };
    Ok(SettingValue::Target(target))
}

/// The pairs `KEY VALUE KEY VALUE ...` of `settings set`, checked.
pub fn parse_setting_pairs(pairs: &[String]) -> Result<Vec<(&'static str, SettingValue)>, String> {
    if !pairs.len().is_multiple_of(2) {
        return Err("settings set takes KEY VALUE pairs".into());
    }
    let mut parsed: Vec<(&'static str, SettingValue)> = Vec::new();
    for pair in pairs.chunks(2) {
        let (key, value) = parse_setting(&pair[0], &pair[1])?;
        if parsed.iter().any(|(k, _)| *k == key) {
            return Err(format!("{} is given twice", pair[0]));
        }
        parsed.push((key, value));
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("velia-cli").chain(args.iter().copied()))
            .and_then(Cli::validate)
    }

    fn connect_options(args: &[&str]) -> ConnectOptions {
        match parse(args).unwrap().command {
            Command::Connect(c) => c.options(),
            other => panic!("not connect: {other:?}"),
        }
    }

    #[test]
    fn args_parse() {
        let o = connect_options(&["connect", "CH"]);
        assert!(matches!(o.target, Some(ConnectTarget::Country(_))));
        let o = connect_options(&["connect", "ch#1"]);
        assert_eq!(o.target, Some(ConnectTarget::Server("CH#1".into())));
        let cli = parse(&["login", "--username", "a", "--password-stdin"]).unwrap();
        let Command::Login {
            username,
            password_stdin,
        } = cli.command
        else {
            panic!("not login");
        };
        assert_eq!(username.as_deref(), Some("a"));
        assert!(password_stdin);
        let e = parse(&["bogus"]).unwrap_err();
        assert_eq!(e.exit_code(), 2);
        let e = parse(&["connect", "not a target"]).unwrap_err();
        assert_eq!(e.exit_code(), 2);
    }

    #[test]
    fn args_parse_features() {
        let o = connect_options(&["connect", "US", "--city", "Miami", "--p2p"]);
        assert_eq!(o.city.as_deref(), Some("Miami"));
        assert_eq!(o.feature.as_deref(), Some("p2p"));
        let o = connect_options(&["connect", "--secure-core", "--protocol", "stealth"]);
        assert_eq!(o.feature.as_deref(), Some("secure-core"));
        assert_eq!(o.protocol.as_deref(), Some("stealth"));
        assert!(connect_options(&["connect", "--tor"]).feature.as_deref() == Some("tor"));
        assert!(connect_options(&["connect", "--random"]).random);
        let o = connect_options(&["connect", "--profile", "p-1", "--protocol", "smart"]);
        assert_eq!(o.profile.as_deref(), Some("p-1"));
        assert_eq!(o.protocol.as_deref(), Some("smart"));
        assert_eq!(o.target, None);

        // Usage errors, exit code 2.
        for bad in [
            &["connect", "--p2p", "--tor"][..],
            &["connect", "CH", "--profile", "p-1"],
            &["connect", "--profile", "p-1", "--random"],
            &["connect", "--profile", "p-1", "--p2p"],
            &["connect", "CH", "--random"],
            &["connect", "--city", "Miami"],
            &["connect", "--protocol", "openvpn"],
            &["connect", "CH#1", "--p2p"],
            &["connect", "CH#1", "--tor"],
            &["connect", "CH#1", "--secure-core"],
            &["connect", "CH#1", "--city", "Zurich"],
        ] {
            let e = parse(bad).unwrap_err();
            assert_eq!(e.exit_code(), 2, "{bad:?}");
        }

        assert!(matches!(
            parse(&["reconnect"]).unwrap().command,
            Command::Reconnect
        ));
        assert!(matches!(
            parse(&["change-server"]).unwrap().command,
            Command::ChangeServer
        ));
        assert!(matches!(
            parse(&["netshield"]).unwrap().command,
            Command::Netshield
        ));
        assert!(matches!(
            parse(&["profiles"]).unwrap().command,
            Command::Profiles
        ));
        assert!(matches!(
            parse(&["settings"]).unwrap().command,
            Command::Settings { action: None }
        ));
        let Command::Settings {
            action: Some(SettingsAction::Set { pairs }),
        } = parse(&["settings", "set", "netshield", "1", "ipv6", "off"])
            .unwrap()
            .command
        else {
            panic!("not settings set");
        };
        assert_eq!(pairs, ["netshield", "1", "ipv6", "off"]);
        assert_eq!(
            parse(&["settings", "set", "netshield"])
                .unwrap_err()
                .exit_code(),
            2
        );
        assert_eq!(parse(&["settings", "set"]).unwrap_err().exit_code(), 2);
        assert!(matches!(
            parse(&["settings", "exclude", "US/Miami"]).unwrap().command,
            Command::Settings {
                action: Some(SettingsAction::Exclude { .. })
            }
        ));
        assert!(matches!(
            parse(&["settings", "include", "CH"]).unwrap().command,
            Command::Settings {
                action: Some(SettingsAction::Include { .. })
            }
        ));
        assert!(matches!(
            parse(&["profile", "show", "p-1"]).unwrap().command,
            Command::Profile {
                action: ProfileAction::Show { .. }
            }
        ));
        assert!(matches!(
            parse(&["profile", "remove", "p-1"]).unwrap().command,
            Command::Profile {
                action: ProfileAction::Remove { .. }
            }
        ));
        let Command::Profile {
            action: ProfileAction::Add(add),
        } = parse(&[
            "profile",
            "add",
            "--name",
            "Work",
            "--country",
            "us",
            "--city",
            "Miami",
            "--feature",
            "p2p",
            "--protocol",
            "wireguard",
            "--netshield",
            "1",
            "--port-forwarding",
            "on",
            "--moderate-nat",
            "off",
            "--vpn-accelerator",
            "on",
            "--open-url",
            "https://example.org",
            "--category",
            "gaming",
            "--color",
            "red",
        ])
        .unwrap()
        .command
        else {
            panic!("not profile add");
        };
        let d = add.draft();
        assert_eq!(d.name, "Work");
        assert_eq!(d.country.as_deref(), Some("US"));
        assert_eq!(d.city.as_deref(), Some("Miami"));
        assert_eq!(d.feature.as_deref(), Some("p2p"));
        assert_eq!(d.protocol.as_deref(), Some("wireguard"));
        assert_eq!(d.netshield, Some(1));
        assert_eq!(d.port_forwarding, Some(true));
        assert_eq!(d.moderate_nat, Some(false));
        assert_eq!(d.vpn_accelerator, Some(true));
        assert_eq!(d.open_url.as_deref(), Some("https://example.org"));
        assert_eq!((d.category.as_str(), d.color.as_str()), ("gaming", "red"));
        for bad in [
            &["profile", "add"][..],
            &[
                "profile",
                "add",
                "--name",
                "x",
                "--country",
                "US",
                "--server",
                "US#1",
            ],
            &[
                "profile",
                "add",
                "--name",
                "x",
                "--random",
                "--country",
                "US",
            ],
            &["profile", "add", "--name", "x", "--city", "Miami"],
            &[
                "profile",
                "add",
                "--name",
                "x",
                "--server",
                "CH#1",
                "--feature",
                "p2p",
            ],
            &["profile", "add", "--name", "x", "--netshield", "3"],
            &[
                "profile",
                "add",
                "--name",
                "x",
                "--open-url",
                "u",
                "--open-app",
                "a.desktop",
            ],
            &[
                "profile",
                "add",
                "--name",
                "x",
                "--port-forwarding",
                "maybe",
            ],
        ] {
            assert_eq!(parse(bad).unwrap_err().exit_code(), 2, "{bad:?}");
        }
    }

    #[test]
    fn profile_add_defaults() {
        let Command::Profile {
            action: ProfileAction::Add(add),
        } = parse(&["profile", "add", "--name", "Plain", "--server", "ch#1"])
            .unwrap()
            .command
        else {
            panic!("not profile add");
        };
        let d = add.draft();
        assert_eq!(d.category, "speed");
        assert_eq!(d.color, "purple");
        assert_eq!(d.server.as_deref(), Some("CH#1"));
        assert_eq!(d.country, None);
        assert!(!d.random);
        assert_eq!(d.netshield, None);
    }

    #[test]
    fn settings_values_parse() {
        let ok = |k: &str, v: &str| parse_setting(k, v).unwrap();
        assert_eq!(ok("ipv6", "on"), ("Ipv6", SettingValue::Flag(true)));
        assert_eq!(ok("ipv6", "off"), ("Ipv6", SettingValue::Flag(false)));
        assert_eq!(
            ok("alternative-routing", "on"),
            ("AlternativeRouting", SettingValue::Flag(true))
        );
        assert_eq!(ok("netshield", "2"), ("NetShield", SettingValue::Level(2)));
        assert_eq!(
            ok("custom-dns", "none"),
            ("CustomDns", SettingValue::List(vec![]))
        );
        assert_eq!(
            ok("custom-dns", "1.1.1.1,9.9.9.9"),
            (
                "CustomDns",
                SettingValue::List(vec!["1.1.1.1".into(), "9.9.9.9".into()])
            )
        );
        assert_eq!(
            ok("protocol", "stealth"),
            ("Protocol", SettingValue::Text("stealth".into()))
        );
        assert_eq!(ok("vpn-accelerator", "off").0, "VpnAccelerator");
        assert_eq!(ok("moderate-nat", "on").0, "ModerateNat");
        assert_eq!(ok("port-forwarding", "on").0, "PortForwarding");
        for (k, v) in [
            ("netshield", "3"),
            ("netshield", "on"),
            ("ipv6", "yes"),
            ("protocol", "openvpn"),
            ("custom-dns", "not-an-ip"),
            ("custom-dns", "1.1.1.1,"),
            ("custom-dns", ""),
            ("excluded-locations", "CH"),
            ("bogus", "on"),
        ] {
            assert!(parse_setting(k, v).is_err(), "{k} {v}");
        }
        let pairs = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            parse_setting_pairs(&pairs(&["ipv6", "off", "netshield", "0"]))
                .unwrap()
                .len(),
            2
        );
        assert!(parse_setting_pairs(&pairs(&["ipv6", "off", "netshield"])).is_err());
        assert!(parse_setting_pairs(&pairs(&["ipv6", "off", "ipv6", "on"])).is_err());
    }

    #[test]
    fn protection_settings_parse() {
        let ok = |k: &str, v: &str| parse_setting(k, v).unwrap();
        for mode in ["off", "standard", "advanced"] {
            assert_eq!(
                ok("kill-switch", mode),
                ("KillSwitch", SettingValue::Text(mode.into()))
            );
        }
        assert_eq!(
            ok("allow-lan", "on"),
            ("AllowLan", SettingValue::Flag(true))
        );
        assert_eq!(
            ok("allow-lan", "off"),
            ("AllowLan", SettingValue::Flag(false))
        );
        for mode in ["off", "exclude", "include"] {
            assert_eq!(
                ok("split-tunneling", mode),
                ("SplitTunneling", SettingValue::Text(mode.into()))
            );
        }
        for (k, v) in [
            ("kill-switch", "on"),
            ("kill-switch", "strict"),
            ("kill-switch", ""),
            ("allow-lan", "yes"),
            ("split-tunneling", "on"),
            ("split-tunneling", "Exclude"),
            // The lists change with `split add` and `split remove`.
            ("split-exclude-apps", "firefox"),
        ] {
            assert!(parse_setting(k, v).is_err(), "{k} {v}");
        }
    }

    fn split(args: &[&str]) -> (&'static str, SplitSide, SplitEntry) {
        let command = parse(args).unwrap().command;
        match command {
            Command::Split {
                action: SplitAction::Add { side, entry },
            } => ("add", side, entry),
            Command::Split {
                action: SplitAction::Remove { side, entry },
            } => ("remove", side, entry),
            other => panic!("not split add or remove: {other:?}"),
        }
    }

    #[test]
    fn split_add_and_remove_parse() {
        let (verb, side, entry) = split(&["split", "add", "exclude", "app", "org.kde.konsole"]);
        assert_eq!((verb, side), ("add", SplitSide::Exclude));
        assert!(matches!(entry, SplitEntry::App { id } if id == "org.kde.konsole"));
        let (verb, side, entry) = split(&["split", "add", "include", "ip", "10.0.0.0/8"]);
        assert_eq!((verb, side), ("add", SplitSide::Include));
        assert!(matches!(entry, SplitEntry::Ip { cidr } if cidr == "10.0.0.0/8"));
        let (verb, side, entry) = split(&["split", "remove", "include", "app", "firefox"]);
        assert_eq!((verb, side), ("remove", SplitSide::Include));
        assert!(matches!(entry, SplitEntry::App { id } if id == "firefox"));
        let (verb, _, entry) = split(&["split", "remove", "exclude", "ip", "192.168.0.0/16"]);
        assert_eq!(verb, "remove");
        assert!(matches!(entry, SplitEntry::Ip { cidr } if cidr == "192.168.0.0/16"));
    }

    #[test]
    fn split_list_parses() {
        assert!(matches!(
            parse(&["split", "list"]).unwrap().command,
            Command::Split {
                action: SplitAction::List
            }
        ));
    }

    #[test]
    fn split_wrong_usage_is_refused() {
        for args in [
            &["split"][..],
            &["split", "add"],
            &["split", "add", "exclude"],
            &["split", "add", "exclude", "app"],
            &["split", "add", "exclude", "app", "a", "b"],
            &["split", "add", "off", "app", "firefox"],
            &["split", "add", "exclude", "path", "/bin/ls"],
            &["split", "remove", "app", "firefox"],
            &["split", "list", "exclude"],
        ] {
            let e = parse(args).unwrap_err();
            assert_eq!(e.exit_code(), 2, "{args:?}");
        }
    }

    #[test]
    fn kill_switch_off_parses() {
        assert!(matches!(
            parse(&["kill-switch", "off"]).unwrap().command,
            Command::KillSwitch {
                action: KillSwitchAction::Off
            }
        ));
        for args in [
            &["kill-switch"][..],
            &["kill-switch", "on"],
            &["kill-switch", "standard"],
            &["kill-switch", "off", "now"],
        ] {
            assert_eq!(parse(args).unwrap_err().exit_code(), 2, "{args:?}");
        }
    }

    fn run_command(args: &[&str]) -> Vec<String> {
        match parse(args).unwrap().command {
            Command::Run { command } => command,
            other => panic!("not run: {other:?}"),
        }
    }

    #[test]
    fn run_takes_the_command_as_given() {
        assert_eq!(run_command(&["run", "ls"]), ["ls"]);
        assert_eq!(
            run_command(&["run", "ls", "-l", "/tmp"]),
            ["ls", "-l", "/tmp"]
        );
        assert_eq!(
            run_command(&["run", "--", "firefox", "--private-window"]),
            ["firefox", "--private-window"]
        );
        // After the first word, a double dash is the command's own.
        assert_eq!(
            run_command(&["run", "--", "ls", "--", "-l"]),
            ["ls", "--", "-l"]
        );
    }

    #[test]
    fn run_without_command_is_a_usage_error() {
        assert_eq!(parse(&["run"]).unwrap_err().exit_code(), 2);
        assert_eq!(parse(&["run", "--"]).unwrap_err().exit_code(), 2);
    }

    #[test]
    fn run_help_names_the_app_id() {
        let e = parse(&["run", "--help"]).unwrap_err();
        let help = e.to_string();
        assert!(help.contains("velia-split"), "{help}");
        assert!(help.contains("app-velia\\x2dsplit-"), "{help}");
    }

    #[test]
    fn run_help_matches_the_helper() {
        let mut cli = Cli::command();
        let run = cli.find_subcommand_mut("run").expect("run");
        let help = run.render_long_help().to_string();
        // The helper counts velia-split as listed in both modes: no list
        // entry is needed.
        assert!(!help.contains("add it with"), "{help}");
        assert!(help.contains("velia-split"), "{help}");
        assert!(help.contains("exclude mode"), "{help}");
        assert!(help.contains("include mode"), "{help}");
    }

    #[test]
    fn args_parse_profiles_and_split() {
        use std::collections::BTreeMap;

        use velia_core::recents::TargetValue;

        let pairs = |args: &[&str]| {
            let Command::Settings {
                action: Some(SettingsAction::Set { pairs }),
            } = parse(args).unwrap().command
            else {
                panic!("not settings set: {args:?}");
            };
            parse_setting_pairs(&pairs)
        };
        let target = |entries: &[(&str, TargetValue)]| {
            SettingValue::Target(
                entries
                    .iter()
                    .map(|(k, v)| ((*k).to_string(), v.clone()))
                    .collect::<BTreeMap<_, _>>(),
            )
        };
        let text = |v: &str| TargetValue::Text(v.to_string());
        assert_eq!(
            pairs(&["settings", "set", "default-connection", "last"]).unwrap(),
            [(
                keys::DEFAULT_CONNECTION,
                target(&[("Last", TargetValue::Flag(true))])
            )]
        );
        for (value, expected) in [
            ("fastest", target(&[])),
            ("random", target(&[("Random", TargetValue::Flag(true))])),
            ("ch", target(&[("Country", text("CH"))])),
            (
                "US/Miami",
                target(&[("Country", text("US")), ("City", text("Miami"))]),
            ),
            ("ch#1", target(&[("Server", text("CH#1"))])),
        ] {
            assert_eq!(
                pairs(&["settings", "set", "default-connection", value]).unwrap(),
                [(keys::DEFAULT_CONNECTION, expected)],
                "{value}"
            );
        }
        assert!(pairs(&["settings", "set", "default-connection", "C H"]).is_err());
        assert_eq!(
            pairs(&["settings", "set", "auto-connect", "on"]).unwrap(),
            [(keys::AUTO_CONNECT, SettingValue::Flag(true))]
        );
        assert_eq!(
            pairs(&["settings", "set", "connect-on-untrusted-wifi", "on"]).unwrap(),
            [(keys::CONNECT_ON_UNTRUSTED_WIFI, SettingValue::Flag(true))]
        );
        assert_eq!(
            pairs(&["settings", "set", "trusted-networks", "none"]).unwrap(),
            [(keys::TRUSTED_NETWORKS, SettingValue::List(Vec::new()))]
        );
        for key in [
            "open-window-at-login",
            "notifications",
            "port-notifications",
            "open-wifi-warning",
        ] {
            assert!(pairs(&["settings", "set", key, "off"]).is_ok(), "{key}");
            assert!(pairs(&["settings", "set", key, "maybe"]).is_err(), "{key}");
        }
        assert!(matches!(
            parse(&["settings", "reset"]).unwrap().command,
            Command::Settings {
                action: Some(SettingsAction::Reset)
            }
        ));
        let Command::Settings {
            action: Some(SettingsAction::Trust { ssid }),
        } = parse(&["settings", "trust", "Casa Mia"]).unwrap().command
        else {
            panic!("not settings trust");
        };
        assert_eq!(ssid, "Casa Mia");
        assert!(matches!(
            parse(&["settings", "distrust", "Casa"]).unwrap().command,
            Command::Settings {
                action: Some(SettingsAction::Distrust { .. })
            }
        ));
        let o = connect_options(&["connect", "US", "--state", "New York"]);
        assert_eq!(o.state.as_deref(), Some("New York"));
        assert_eq!(
            o.target,
            Some(ConnectTarget::Country("US".parse().unwrap()))
        );
        for bad in [
            &["connect", "--state", "New York"][..],
            &["connect", "US#1", "--state", "New York"],
            &["connect", "--random", "--state", "New York"],
        ] {
            assert_eq!(parse(bad).unwrap_err().exit_code(), 2, "{bad:?}");
        }
    }
}
