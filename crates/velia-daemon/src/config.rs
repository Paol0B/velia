//! Daemon configuration from the environment of the user service.

use std::ffi::OsString;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use velia_agent::{AGENT_ADDR, AgentRoots, NAT_PMP_ADDR};
use velia_net::TUNNEL_INTERFACE;

/// Base URL of a fake API, honoured only by builds with the
/// `insecure-test-transport` feature.
#[cfg(feature = "insecure-test-transport")]
const API_URL_VAR: &str = "VELIA_API_URL";

/// A fake DNS-over-HTTPS provider for the alternative route, such as
/// `http://127.0.0.1:18053/dns-query`, honoured only by builds with the
/// `insecure-test-transport` feature.
#[cfg(feature = "insecure-test-transport")]
const DOH_URL_VAR: &str = "VELIA_DOH_URL";

/// A PEM file whose certificates the local agent's server certificate may
/// also chain to, such as the fake agent's CA, honoured only by builds with
/// the `insecure-test-transport` feature.
#[cfg(feature = "insecure-test-transport")]
const AGENT_CA_VAR: &str = "VELIA_AGENT_CA";

/// The folders of NetworkManager's VPN plugin descriptions, separated by
/// `:`, in place of `VPN_PLUGIN_DIRS`, such as an empty folder to try a
/// system without the `protun` plugin; honoured only by builds with the
/// `insecure-test-transport` feature.
#[cfg(feature = "insecure-test-transport")]
const VPN_DIRS_VAR: &str = "VELIA_NM_VPN_DIRS";

/// The refresh intervals of the server data as `logicals=S,loads=S`, in
/// seconds, in place of the defaults, honoured only by builds with the
/// `insecure-test-transport` feature.
#[cfg(feature = "insecure-test-transport")]
const INTERVALS_VAR: &str = "VELIA_TEST_INTERVALS";

/// A port of 127.0.0.1 where nothing listens, for tests: the discard port.
const CLOSED_PORT: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 9);

/// Refresh intervals of the server data, before jitter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Intervals {
    pub loads: Duration,
    pub logicals: Duration,
    pub client_config: Duration,
    /// Age after which the location is read again after a disconnection.
    pub location_max_age: Duration,
    /// First wait after a failed fetch, doubled up to the normal interval.
    pub retry_first: Duration,
    /// The names of the cities in the daemon's language.
    pub city_names: Duration,
}

impl Default for Intervals {
    fn default() -> Self {
        Self {
            loads: Duration::from_secs(15 * 60),
            logicals: Duration::from_secs(3 * 60 * 60),
            client_config: Duration::from_secs(3 * 60 * 60),
            location_max_age: Duration::from_secs(15 * 60),
            retry_first: Duration::from_secs(60),
            city_names: Duration::from_secs(7 * 24 * 60 * 60),
        }
    }
}

/// Where the server's local agent and its NAT-PMP gateway answer, inside the
/// tunnel, and how long the daemon waits on them.
#[derive(Debug, Clone)]
pub struct AgentEndpoints {
    pub agent: SocketAddr,
    pub nat_pmp: SocketAddr,
    /// The only interface the probe, the agent and NAT-PMP leave through:
    /// the tunnel's, `velia0`. `None` only for fakes on 127.0.0.1.
    pub interface: Option<String>,
    /// The roots the agent's server certificate must chain to.
    pub roots: AgentRoots,
    /// The longest wait for a connection to the agent, and for a NAT-PMP
    /// reply before the request goes again.
    pub connect_timeout: Duration,
    /// A port mapping is asked for again after this long, counted from the
    /// gateway's reply: 45 s, before the 60 s lease ends, so that a late
    /// request never lets the port lapse (win-app renews at half the
    /// lease). Still one wake-up per lease.
    pub mapping_interval: Duration,
    /// After a drop, the agent is reached again after a random wait up to
    /// this long.
    pub drop_retry_max: Duration,
}

impl Default for AgentEndpoints {
    fn default() -> Self {
        Self {
            agent: AGENT_ADDR,
            nat_pmp: NAT_PMP_ADDR,
            interface: Some(TUNNEL_INTERFACE.to_string()),
            roots: AgentRoots::proton(),
            connect_timeout: Duration::from_secs(10),
            mapping_interval: Duration::from_secs(45),
            drop_retry_max: Duration::from_secs(10),
        }
    }
}

/// Which `velia-helper` the daemon calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelperBus {
    /// `io.github.paol0b.Velia.Helper1` on the system bus, at its standard
    /// address: the only value `Config::from_env` gives, in every build.
    System,
    /// No service: every call is `Unavailable`, so whatever needs it is
    /// refused. `Config::for_tests` in a build without `test-support`.
    #[doc(hidden)]
    None,
    /// The policy is kept in memory and answered as the service would; no
    /// bus is called. `Config::for_tests` only, and only in builds with
    /// the `test-support` feature (the workspace's dev-dependencies).
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    InMemoryForTests,
    /// The service on a private bus, at this address. Only in builds with
    /// the `insecure-test-transport` feature: a release build cannot name
    /// another bus.
    #[cfg(feature = "insecure-test-transport")]
    #[doc(hidden)]
    Address(String),
}

#[derive(Debug, Clone)]
pub struct Config {
    pub api_base_url: String,
    /// `$XDG_CACHE_HOME/velia`, or `$HOME/.cache/velia`.
    pub cache_dir: PathBuf,
    /// `$XDG_STATE_HOME/velia`, or `$HOME/.local/state/velia`: the marker
    /// that asks the next start to forget the saved session.
    pub state_dir: PathBuf,
    /// `$XDG_CONFIG_HOME/velia`, or `$HOME/.config/velia`: `settings.toml`.
    pub config_dir: PathBuf,
    /// Where NetworkManager's VPN plugins are described: `VPN_PLUGIN_DIRS`.
    pub vpn_plugin_dirs: Vec<PathBuf>,
    /// The only DNS-over-HTTPS provider of the alternative route, from
    /// `VELIA_DOH_URL` in builds with the `insecure-test-transport` feature;
    /// always `None` in other builds.
    pub doh_url: Option<String>,
    /// The local login name, `$USER`.
    pub login_name: String,
    pub intervals: Intervals,
    pub agent: AgentEndpoints,
    /// The privileged service: [`HelperBus::System`], never from the
    /// environment.
    pub helper: HelperBus,
    /// The tray icon (StatusNotifierItem) and its menu. Off in
    /// `Config::for_tests`.
    pub tray: bool,
    /// The desktop notifications. Off in `Config::for_tests`.
    pub notifications: bool,
    /// The daemon may start and reach the graphical app. Off in
    /// `Config::for_tests`.
    pub gui: bool,
    /// The daemon follows the Wi-Fi of NetworkManager on the system bus
    ///. Off in `Config::for_tests`.
    pub wifi: bool,
    /// The daemon's language as a tag such as `it-IT` or `it`, from
    /// `LANGUAGE`, `LC_ALL`, `LC_MESSAGES` and `LANG`, in this order;
    /// `en` when none says otherwise. `en` in `Config::for_tests`.
    pub language: String,
    /// The daemon keeps the XDG autostart file of `OpenWindowAtLogin` and
    /// connects once per graphical session when `AutoConnect` asks. Off in
    /// `Config::for_tests`.
    pub autostart: bool,
    /// The daemon's texts are translated with the catalogue built in for
    /// [`Config::language`]. Off in `Config::for_tests`: English.
    pub catalog: bool,
    /// `$XDG_RUNTIME_DIR`: where the daemon notes that this graphical
    /// session already had its automatic connection. `None` without it.
    pub runtime_dir: Option<PathBuf>,
    /// The ISO 3166-1 names of the countries, for the tray's recent
    /// connections. `None`: the country code is shown.
    pub iso_codes: Option<IsoCodes>,
}

/// Where the names of the countries are, read when the tray menu is built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsoCodes {
    /// `iso-codes`' `json/iso_3166-1.json`.
    pub json: PathBuf,
    /// The translation of those names into [`Config::language`]: the
    /// `iso_3166-1.mo` of the locale, when there is a language other than
    /// English.
    pub mo: Option<PathBuf>,
}

/// The language of the first of `LANGUAGE` (its first entry), `LC_ALL`,
/// `LC_MESSAGES` and `LANG` that is set and not empty, as a tag:
/// `it_IT.UTF-8` gives `it-IT`; `C`, `POSIX` and nothing give `en`.
fn language(var: &impl Fn(&str) -> Option<OsString>) -> String {
    let value = ["LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG"]
        .into_iter()
        .filter_map(|name| var(name).and_then(|v| v.into_string().ok()))
        .map(|v| v.split(':').next().unwrap_or_default().to_string())
        .find(|v| !v.is_empty());
    let Some(value) = value else {
        return "en".to_string();
    };
    let tag = value
        .split(['.', '@'])
        .next()
        .unwrap_or_default()
        .replace('_', "-");
    let valid = !tag.is_empty()
        && tag.len() <= 16
        && tag.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && tag.as_bytes()[0].is_ascii_alphabetic();
    if !valid || tag == "C" || tag == "POSIX" {
        return "en".to_string();
    }
    tag
}

impl Config {
    /// The language of [`Config::language`] without its region, in lower
    /// case: `it` for `it-IT`.
    pub fn base_language(&self) -> String {
        self.language
            .split('-')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase()
    }
}

impl Config {
    /// Reads `USER`, `XDG_CACHE_HOME`, `XDG_STATE_HOME`, `XDG_CONFIG_HOME`
    /// and `HOME`, and `VELIA_API_URL`, `VELIA_DOH_URL`, `VELIA_NM_VPN_DIRS`
    /// and the file `VELIA_AGENT_CA` names in builds with the
    /// `insecure-test-transport` feature. Call it outside the runtime: it may
    /// read that file.
    pub fn from_env() -> Result<Config, String> {
        Self::from_vars(|name| std::env::var_os(name))
    }

    /// A configuration for tests: every directory under `dir`, never the
    /// user's home, the API, the local agent and NAT-PMP at a closed port of
    /// 127.0.0.1, a drop of the agent retried within 500 ms, and one VPN
    /// plugin folder, `dir/vpn-plugins`, that this call fills with a valid
    /// description of Proton's `protun` plugin and a fake program.
    #[doc(hidden)]
    pub fn for_tests(dir: &Path) -> Config {
        let plugins = dir.join("vpn-plugins");
        fake_protun_plugin(&plugins);
        Config {
            api_base_url: "http://127.0.0.1:9".to_string(),
            cache_dir: dir.join("cache"),
            state_dir: dir.join("state"),
            config_dir: dir.join("config"),
            vpn_plugin_dirs: vec![plugins],
            doh_url: None,
            login_name: "velia-tester".to_string(),
            intervals: Intervals::default(),
            agent: AgentEndpoints {
                agent: CLOSED_PORT,
                nat_pmp: CLOSED_PORT,
                interface: None,
                drop_retry_max: Duration::from_millis(500),
                ..AgentEndpoints::default()
            },
            helper: test_helper(),
            tray: false,
            notifications: false,
            gui: false,
            wifi: false,
            language: "en".to_string(),
            autostart: false,
            catalog: false,
            runtime_dir: None,
            iso_codes: None,
        }
    }

    /// As [`Config::from_env`], reading the variables from `var`.
    #[doc(hidden)]
    pub fn from_vars(var: impl Fn(&str) -> Option<OsString>) -> Result<Config, String> {
        let login_name = var("USER")
            .and_then(|v| v.into_string().ok())
            .filter(|v| !v.is_empty())
            .ok_or("USER is not set or not valid UTF-8")?;
        let cache_home = base_dir(&var, "XDG_CACHE_HOME", ".cache")?;
        let state_home = base_dir(&var, "XDG_STATE_HOME", ".local/state")?;
        let config_home = base_dir(&var, "XDG_CONFIG_HOME", ".config")?;
        let language = language(&var);

        Ok(Config {
            api_base_url: api_base_url(&var),
            cache_dir: cache_home.join("velia"),
            state_dir: state_home.join("velia"),
            config_dir: config_home.join("velia"),
            vpn_plugin_dirs: vpn_plugin_dirs(&var),
            doh_url: doh_url(&var),
            login_name,
            intervals: intervals(&var)?,
            agent: agent_endpoints(&var)?,
            helper: HelperBus::System,
            tray: true,
            notifications: true,
            gui: true,
            wifi: true,
            iso_codes: Some(iso_codes(&language)),
            language,
            autostart: true,
            catalog: true,
            runtime_dir: base_dir_if_set(&var, "XDG_RUNTIME_DIR"),
        })
    }
}

/// The service of `Config::for_tests`: in memory with `test-support`,
/// none without.
fn test_helper() -> HelperBus {
    #[cfg(any(test, feature = "test-support"))]
    return HelperBus::InMemoryForTests;
    #[cfg(not(any(test, feature = "test-support")))]
    return HelperBus::None;
}

/// Writes in `dir` a description of the `protun` plugin, as Proton's
/// package installs it, whose program is a script that only fails. Each
/// file is written to a name of its own and renamed, so that tests sharing
/// `dir` never read half a file.
fn fake_protun_plugin(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static WRITES: AtomicU64 = AtomicU64::new(0);
    let put = |name: &str, contents: &str, mode: u32| {
        let unique = WRITES.fetch_add(1, Ordering::Relaxed);
        let temporary = dir.join(format!(".{name}.{}.{unique}", std::process::id()));
        std::fs::write(&temporary, contents).expect("write the fake VPN plugin");
        std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(mode))
            .expect("set the mode of the fake VPN plugin");
        std::fs::rename(&temporary, dir.join(name)).expect("put the fake VPN plugin in place");
    };
    std::fs::create_dir_all(dir).expect("create the fake VPN plugin folder");
    let program = dir.join("nm-protun-service");
    put("nm-protun-service", "#!/bin/sh\nexit 1\n", 0o755);
    put(
        "nm-protun.name",
        &format!(
            "[VPN Connection]\nname=protun\nservice={}\nprogram={}\n",
            velia_net::PROTUN_SERVICE,
            program.display()
        ),
        0o644,
    );
}

/// `name` when it is set to an absolute path.
fn base_dir_if_set(var: &impl Fn(&str) -> Option<OsString>, name: &str) -> Option<PathBuf> {
    var(name)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

/// The names of the countries on the usual path of the `iso-codes` package,
/// and their translation into `language` (a tag such as `it-IT`) from the
/// system's locale folder.
fn iso_codes(language: &str) -> IsoCodes {
    let base = language
        .split('-')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    IsoCodes {
        json: PathBuf::from("/usr/share/iso-codes/json/iso_3166-1.json"),
        mo: (base != "en").then(|| {
            PathBuf::from(format!(
                "/usr/share/locale/{base}/LC_MESSAGES/iso_3166-1.mo"
            ))
        }),
    }
}

/// The XDG base directory in `xdg_var`, or `$HOME/<under_home>`. XDG Base
/// Directory: an empty or relative path is ignored.
fn base_dir(
    var: &impl Fn(&str) -> Option<OsString>,
    xdg_var: &str,
    under_home: &str,
) -> Result<PathBuf, String> {
    let absolute = |name: &str| var(name).map(PathBuf::from).filter(|p| p.is_absolute());
    match absolute(xdg_var) {
        Some(path) => Ok(path),
        None => Ok(absolute("HOME")
            .ok_or("HOME is not set to an absolute path")?
            .join(under_home)),
    }
}

#[cfg(feature = "insecure-test-transport")]
fn api_base_url(var: &impl Fn(&str) -> Option<OsString>) -> String {
    var(API_URL_VAR)
        .and_then(|v| v.into_string().ok())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| velia_api::PROTON_VPN_API.to_string())
}

#[cfg(not(feature = "insecure-test-transport"))]
fn api_base_url(_var: &impl Fn(&str) -> Option<OsString>) -> String {
    velia_api::PROTON_VPN_API.to_string()
}

#[cfg(feature = "insecure-test-transport")]
fn vpn_plugin_dirs(var: &impl Fn(&str) -> Option<OsString>) -> Vec<PathBuf> {
    let named: Vec<PathBuf> = var(VPN_DIRS_VAR)
        .map(|value| {
            std::env::split_paths(&value)
                .filter(|path| path.is_absolute())
                .collect()
        })
        .unwrap_or_default();
    if named.is_empty() {
        return velia_net::VPN_PLUGIN_DIRS.map(PathBuf::from).to_vec();
    }
    tracing::warn!("test build: VPN plugins are looked for in {named:?}");
    named
}

#[cfg(not(feature = "insecure-test-transport"))]
fn vpn_plugin_dirs(_var: &impl Fn(&str) -> Option<OsString>) -> Vec<PathBuf> {
    velia_net::VPN_PLUGIN_DIRS.map(PathBuf::from).to_vec()
}

#[cfg(feature = "insecure-test-transport")]
fn doh_url(var: &impl Fn(&str) -> Option<OsString>) -> Option<String> {
    var(DOH_URL_VAR)
        .and_then(|v| v.into_string().ok())
        .filter(|v| !v.is_empty())
}

#[cfg(not(feature = "insecure-test-transport"))]
fn doh_url(_var: &impl Fn(&str) -> Option<OsString>) -> Option<String> {
    None
}

/// The default intervals, with `logicals` and `loads` from
/// `VELIA_TEST_INTERVALS` when it is set.
#[cfg(feature = "insecure-test-transport")]
fn intervals(var: &impl Fn(&str) -> Option<OsString>) -> Result<Intervals, String> {
    let mut intervals = Intervals::default();
    let Some(value) = var(INTERVALS_VAR).and_then(|v| v.into_string().ok()) else {
        return Ok(intervals);
    };
    for pair in value.split(',').filter(|pair| !pair.is_empty()) {
        let (name, seconds) = pair.split_once('=').ok_or(format!(
            "{INTERVALS_VAR}: expected name=seconds, got {pair}"
        ))?;
        let seconds: u64 = seconds
            .parse()
            .map_err(|e| format!("{INTERVALS_VAR}: {name}: {e}"))?;
        let interval = Duration::from_secs(seconds);
        match name {
            "logicals" => intervals.logicals = interval,
            "loads" => intervals.loads = interval,
            other => return Err(format!("{INTERVALS_VAR}: unknown interval {other}")),
        }
    }
    tracing::warn!("test build: refresh intervals {intervals:?}");
    Ok(intervals)
}

#[cfg(not(feature = "insecure-test-transport"))]
fn intervals(_var: &impl Fn(&str) -> Option<OsString>) -> Result<Intervals, String> {
    Ok(Intervals::default())
}

/// Inside the tunnel, with Proton's roots and the certificates of the file
/// `VELIA_AGENT_CA` names, read here.
#[cfg(feature = "insecure-test-transport")]
fn agent_endpoints(var: &impl Fn(&str) -> Option<OsString>) -> Result<AgentEndpoints, String> {
    let Some(path) = var(AGENT_CA_VAR).filter(|v| !v.is_empty()) else {
        return Ok(AgentEndpoints::default());
    };
    let path = PathBuf::from(path);
    let pem = std::fs::read_to_string(&path)
        .map_err(|e| format!("{AGENT_CA_VAR}: cannot read {}: {e}", path.display()))?;
    let roots = AgentRoots::with_test_root(&pem).map_err(|e| format!("{AGENT_CA_VAR}: {e}"))?;
    tracing::warn!(
        "test build: the local agent may also chain to {}",
        path.display()
    );
    Ok(AgentEndpoints {
        roots,
        ..AgentEndpoints::default()
    })
}

#[cfg(not(feature = "insecure-test-transport"))]
fn agent_endpoints(_var: &impl Fn(&str) -> Option<OsString>) -> Result<AgentEndpoints, String> {
    Ok(AgentEndpoints::default())
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn vars(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
        let map: HashMap<String, OsString> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), OsString::from(v)))
            .collect();
        move |name| map.get(name).cloned()
    }

    const ALICE: [(&str, &str); 2] = [("USER", "alice"), ("HOME", "/home/alice")];

    /// `from_env` always gives the system service, whatever the
    /// environment; the address it connects to is pinned in
    /// `protection::system` (`system_bus_variable_is_ignored`).
    #[test]
    fn helper_is_always_the_system_service() {
        let mut pairs = ALICE.to_vec();
        pairs.push(("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/tmp/elsewhere"));
        let config = Config::from_vars(vars(&pairs)).unwrap();
        assert_eq!(config.helper, HelperBus::System);
    }

    #[test]
    fn language_from_the_environment() {
        let of = |pairs: &[(&str, &str)]| {
            let mut all = ALICE.to_vec();
            all.extend_from_slice(pairs);
            Config::from_vars(vars(&all)).unwrap()
        };
        assert_eq!(of(&[]).language, "en");
        assert_eq!(of(&[("LANG", "it_IT.UTF-8")]).language, "it-IT");
        assert_eq!(of(&[("LANG", "it_IT.UTF-8")]).base_language(), "it");
        assert_eq!(
            of(&[("LANG", "it_IT.UTF-8"), ("LC_MESSAGES", "de_DE")]).language,
            "de-DE"
        );
        assert_eq!(
            of(&[("LC_ALL", "fr_FR"), ("LANGUAGE", "it:en")]).language,
            "it"
        );
        assert_eq!(of(&[("LANG", "C.UTF-8")]).language, "en");
        assert_eq!(of(&[("LANG", "POSIX")]).language, "en");
        assert_eq!(of(&[("LANGUAGE", ""), ("LANG", "sv_SE")]).language, "sv-SE");
    }

    #[test]
    fn config_from_env_values() {
        let config = Config::from_vars(vars(&ALICE)).unwrap();
        assert_eq!(config.login_name, "alice");
        assert_eq!(config.cache_dir, PathBuf::from("/home/alice/.cache/velia"));
        assert_eq!(
            config.state_dir,
            PathBuf::from("/home/alice/.local/state/velia")
        );
        assert_eq!(
            config.config_dir,
            PathBuf::from("/home/alice/.config/velia")
        );
        assert_eq!(
            config.vpn_plugin_dirs,
            [
                PathBuf::from("/usr/lib/NetworkManager/VPN"),
                PathBuf::from("/etc/NetworkManager/VPN")
            ]
        );
        assert_eq!(config.doh_url, None);
        assert_eq!(config.api_base_url, velia_api::PROTON_VPN_API);
        assert_eq!(config.intervals.loads, Duration::from_secs(15 * 60));
        assert_eq!(config.intervals.logicals, Duration::from_secs(3 * 3600));
        assert_eq!(
            config.intervals.client_config,
            Duration::from_secs(3 * 3600)
        );
        assert_eq!(
            config.intervals.location_max_age,
            Duration::from_secs(15 * 60)
        );
        assert_eq!(config.agent.agent, AGENT_ADDR);
        assert_eq!(config.agent.nat_pmp, NAT_PMP_ADDR);
        assert_eq!(config.agent.interface.as_deref(), Some("velia0"));

        let config = Config::from_vars(vars(&[
            ALICE[0],
            ALICE[1],
            ("XDG_CACHE_HOME", "/var/cache/a"),
            ("XDG_STATE_HOME", "/var/state/a"),
            ("XDG_CONFIG_HOME", "/var/config/a"),
        ]))
        .unwrap();
        assert_eq!(config.cache_dir, PathBuf::from("/var/cache/a/velia"));
        assert_eq!(config.state_dir, PathBuf::from("/var/state/a/velia"));
        assert_eq!(config.config_dir, PathBuf::from("/var/config/a/velia"));

        // XDG Base Directory: a relative path is invalid and ignored.
        for ignored in ["relative/cache", ""] {
            let config = Config::from_vars(vars(&[
                ALICE[0],
                ALICE[1],
                ("XDG_CACHE_HOME", ignored),
                ("XDG_STATE_HOME", ignored),
                ("XDG_CONFIG_HOME", ignored),
            ]))
            .unwrap();
            assert_eq!(config.cache_dir, PathBuf::from("/home/alice/.cache/velia"));
            assert_eq!(
                config.state_dir,
                PathBuf::from("/home/alice/.local/state/velia")
            );
            assert_eq!(
                config.config_dir,
                PathBuf::from("/home/alice/.config/velia")
            );
        }
        // Every XDG directory set: no need for HOME.
        let config = Config::from_vars(vars(&[
            ALICE[0],
            ("XDG_CACHE_HOME", "/var/cache/a"),
            ("XDG_STATE_HOME", "/var/state/a"),
            ("XDG_CONFIG_HOME", "/var/config/a"),
        ]))
        .unwrap();
        assert_eq!(config.state_dir, PathBuf::from("/var/state/a/velia"));
        let no_config_home = Config::from_vars(vars(&[
            ALICE[0],
            ("XDG_CACHE_HOME", "/var/cache/a"),
            ("XDG_STATE_HOME", "/var/state/a"),
        ]))
        .unwrap_err();
        assert!(no_config_home.contains("HOME"), "{no_config_home}");
        let only_cache =
            Config::from_vars(vars(&[ALICE[0], ("XDG_CACHE_HOME", "/var/cache/a")])).unwrap_err();
        assert!(only_cache.contains("HOME"), "{only_cache}");

        let no_user = Config::from_vars(vars(&[ALICE[1]])).unwrap_err();
        assert!(no_user.contains("USER"), "{no_user}");
        let empty_user = Config::from_vars(vars(&[("USER", ""), ALICE[1]])).unwrap_err();
        assert!(empty_user.contains("USER"), "{empty_user}");
        let no_home = Config::from_vars(vars(&[ALICE[0]])).unwrap_err();
        assert!(no_home.contains("HOME"), "{no_home}");
        let relative_home = Config::from_vars(vars(&[ALICE[0], ("HOME", "alice")])).unwrap_err();
        assert!(relative_home.contains("HOME"), "{relative_home}");
    }

    #[test]
    fn the_desktop_integration_is_on_for_the_service_and_off_for_tests() {
        let config = Config::from_vars(vars(&ALICE)).unwrap();
        assert!(
            [config.tray, config.notifications, config.gui]
                .iter()
                .all(|on| *on)
        );
        let dir = tempfile::tempdir().unwrap();
        let config = Config::for_tests(dir.path());
        assert!(
            ![config.tray, config.notifications, config.gui]
                .iter()
                .any(|on| *on)
        );
    }

    #[test]
    fn test_config_stays_under_its_directory() {
        let temporary = tempfile::tempdir().unwrap();
        let dir = temporary.path();
        let config = Config::for_tests(dir);
        assert!(config.cache_dir.starts_with(dir));
        assert!(config.state_dir.starts_with(dir));
        assert!(config.config_dir.starts_with(dir));
        assert_ne!(config.cache_dir, config.state_dir);
        assert_ne!(config.config_dir, config.state_dir);
        assert_eq!(config.vpn_plugin_dirs.len(), 1);
        assert!(config.vpn_plugin_dirs[0].starts_with(dir));
        assert!(velia_net::protun_plugin_installed(&config.vpn_plugin_dirs));
        assert_eq!(config.doh_url, None);
        // Never 10.2.0.1, which would leave the user's network.
        assert_eq!(config.agent.agent, CLOSED_PORT);
        assert_eq!(config.agent.nat_pmp, CLOSED_PORT);
        assert_eq!(config.agent.interface, None);
        // A second call over the first leaves a valid plugin.
        let again = Config::for_tests(dir);
        assert!(velia_net::protun_plugin_installed(&again.vpn_plugin_dirs));
    }

    #[test]
    fn api_url_override_needs_the_test_build() {
        let config = Config::from_vars(vars(&[
            ALICE[0],
            ALICE[1],
            ("VELIA_API_URL", "http://127.0.0.1:18080"),
        ]))
        .unwrap();
        if cfg!(feature = "insecure-test-transport") {
            assert_eq!(config.api_base_url, "http://127.0.0.1:18080");
        } else {
            assert_eq!(config.api_base_url, velia_api::PROTON_VPN_API);
        }
    }

    #[test]
    fn test_intervals_need_the_test_build() {
        let config = Config::from_vars(vars(&[
            ALICE[0],
            ALICE[1],
            ("VELIA_TEST_INTERVALS", "logicals=90,loads=45"),
        ]))
        .unwrap();
        if cfg!(feature = "insecure-test-transport") {
            assert_eq!(config.intervals.logicals, Duration::from_secs(90));
            assert_eq!(config.intervals.loads, Duration::from_secs(45));
            assert_eq!(
                config.intervals.client_config,
                Intervals::default().client_config
            );
            let bad = Config::from_vars(vars(&[
                ALICE[0],
                ALICE[1],
                ("VELIA_TEST_INTERVALS", "logicals=x"),
            ]));
            assert!(bad.is_err());
        } else {
            assert_eq!(config.intervals, Intervals::default());
        }
    }

    #[test]
    fn doh_url_needs_the_test_build() {
        let config = Config::from_vars(vars(&[
            ALICE[0],
            ALICE[1],
            ("VELIA_DOH_URL", "http://127.0.0.1:18053/dns-query"),
        ]))
        .unwrap();
        if cfg!(feature = "insecure-test-transport") {
            assert_eq!(
                config.doh_url.as_deref(),
                Some("http://127.0.0.1:18053/dns-query")
            );
        } else {
            assert_eq!(config.doh_url, None);
        }
    }

    #[test]
    fn vpn_plugin_dirs_override_needs_the_test_build() {
        let config = Config::from_vars(vars(&[
            ALICE[0],
            ALICE[1],
            (
                "VELIA_NM_VPN_DIRS",
                "/run/gate/no-plugins:relative:/srv/vpn",
            ),
        ]))
        .unwrap();
        if cfg!(feature = "insecure-test-transport") {
            assert_eq!(
                config.vpn_plugin_dirs,
                [
                    PathBuf::from("/run/gate/no-plugins"),
                    PathBuf::from("/srv/vpn")
                ]
            );
        } else {
            assert_eq!(
                config.vpn_plugin_dirs,
                velia_net::VPN_PLUGIN_DIRS.map(PathBuf::from)
            );
        }
        // Nothing usable keeps NetworkManager's folders.
        let config =
            Config::from_vars(vars(&[ALICE[0], ALICE[1], ("VELIA_NM_VPN_DIRS", "")])).unwrap();
        assert_eq!(
            config.vpn_plugin_dirs,
            velia_net::VPN_PLUGIN_DIRS.map(PathBuf::from)
        );
    }

    #[test]
    fn agent_ca_needs_the_test_build() {
        let temporary = tempfile::tempdir().unwrap();
        let ca = temporary.path().join("agent-ca.pem");
        let certificate = velia_api::test_support::signed_certificate(
            &[7; 32],
            Duration::from_secs(3600),
            Duration::from_secs(1800),
        );
        std::fs::write(&ca, certificate.pem).unwrap();
        let missing = temporary.path().join("missing.pem");
        for path in [&ca, &missing] {
            let config = Config::from_vars(vars(&[
                ALICE[0],
                ALICE[1],
                ("VELIA_AGENT_CA", path.to_str().unwrap()),
            ]));
            if cfg!(feature = "insecure-test-transport") && path == &missing {
                let message = config.unwrap_err();
                assert!(message.contains("VELIA_AGENT_CA"), "{message}");
            } else {
                assert_eq!(config.unwrap().agent.agent, AGENT_ADDR);
            }
        }
    }
}
