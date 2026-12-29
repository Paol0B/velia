//! Velia's identity towards the API: honest, never the official app's.

const OS_RELEASE: &str = "/etc/os-release";
const FALLBACK_DISTRO_ID: &str = "linux";
const FALLBACK_DISTRO_VERSION: &str = "unknown";

/// Values of the `x-pm-appversion` and `User-Agent` headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientIdentity {
    pub app_version: String,
    pub user_agent: String,
}

impl ClientIdentity {
    /// Builds the identity for Velia `semver` running on the given distribution.
    ///
    /// Characters that do not belong in a distribution id or version are
    /// dropped, so values read from the system cannot break the header.
    pub fn new(semver: &str, distro_id: &str, distro_version: &str) -> Self {
        let distro_id = header_token(distro_id, FALLBACK_DISTRO_ID);
        let distro_version = header_token(distro_version, FALLBACK_DISTRO_VERSION);
        Self {
            app_version: format!("external-vpn-velia@{semver}-stable"),
            user_agent: format!("Velia/{semver} (Linux; {distro_id}/{distro_version})"),
        }
    }

    /// Builds the identity with `ID` and `VERSION_ID` from `/etc/os-release`,
    /// or `linux`/`unknown` when they are missing.
    pub fn from_os_release(semver: &str) -> Self {
        let content = std::fs::read_to_string(OS_RELEASE).ok();
        Self::from_os_release_content(semver, content.as_deref())
    }

    fn from_os_release_content(semver: &str, content: Option<&str>) -> Self {
        let id = content.and_then(|c| os_release_value(c, "ID"));
        let version = content.and_then(|c| os_release_value(c, "VERSION_ID"));
        Self::new(
            semver,
            id.unwrap_or(FALLBACK_DISTRO_ID),
            version.unwrap_or(FALLBACK_DISTRO_VERSION),
        )
    }
}

fn os_release_value<'a>(content: &'a str, key: &str) -> Option<&'a str> {
    content.lines().find_map(|line| {
        let (k, v) = line.trim().split_once('=')?;
        if k.trim() != key {
            return None;
        }
        let v = v.trim();
        let unquoted = v
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .or_else(|| v.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
            .unwrap_or(v);
        Some(unquoted)
    })
}

fn header_token(value: &str, fallback: &str) -> String {
    let token: String = value
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .collect();
    if token.is_empty() {
        fallback.to_string()
    } else {
        token
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_headers_match_spec() {
        let id = ClientIdentity::new("0.1.0", "fedora", "45");
        assert_eq!(id.app_version, "external-vpn-velia@0.1.0-stable");
        assert_eq!(id.user_agent, "Velia/0.1.0 (Linux; fedora/45)");
    }

    #[test]
    fn os_release_values_are_read_and_unquoted() {
        let content = "NAME=\"Fedora Linux\"\n# comment\nID=fedora\nVERSION_ID=\"45\"\n";
        let id = ClientIdentity::from_os_release_content("0.1.0", Some(content));
        assert_eq!(id.user_agent, "Velia/0.1.0 (Linux; fedora/45)");

        let content = "ID='debian'\nVERSION_ID='13'\n";
        let id = ClientIdentity::from_os_release_content("0.1.0", Some(content));
        assert_eq!(id.user_agent, "Velia/0.1.0 (Linux; debian/13)");
    }

    #[test]
    fn missing_os_release_values_fall_back_to_linux_unknown() {
        let id = ClientIdentity::from_os_release_content("0.1.0", None);
        assert_eq!(id.user_agent, "Velia/0.1.0 (Linux; linux/unknown)");

        let id = ClientIdentity::from_os_release_content("0.1.0", Some("NAME=Arch\nID=arch\n"));
        assert_eq!(id.user_agent, "Velia/0.1.0 (Linux; arch/unknown)");
    }

    #[test]
    fn header_breaking_characters_are_dropped() {
        let id = ClientIdentity::new("0.1.0", "evil\r\nX-Injected: 1", "4 5");
        assert_eq!(id.user_agent, "Velia/0.1.0 (Linux; evilX-Injected1/45)");

        let id = ClientIdentity::new("0.1.0", "\r\n", " ");
        assert_eq!(id.user_agent, "Velia/0.1.0 (Linux; linux/unknown)");
    }

    #[test]
    fn from_os_release_reads_this_system() {
        let id = ClientIdentity::from_os_release("0.1.0");
        assert_eq!(id.app_version, "external-vpn-velia@0.1.0-stable");
        assert!(id.user_agent.starts_with("Velia/0.1.0 (Linux; "));
    }
}
