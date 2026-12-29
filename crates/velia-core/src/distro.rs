//! How to install Proton's protun plugin (Stealth) on the running
//! distribution, from the content of `/etc/os-release`.

/// The family of the distribution, for its package manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// Fedora with an image-based system (Silverblue, Kinoite and their derivatives):
    /// packages are layered with `rpm-ostree`.
    FedoraAtomic,
    Fedora,
    Debian,
    Arch,
    Other,
}

impl Family {
    /// `ID` and then each word of `ID_LIKE`; `ostree` is true when
    /// `/run/ostree-booted` exists.
    pub fn detect(os_release: &str, ostree: bool) -> Self {
        let ids = ["ID", "ID_LIKE"]
            .into_iter()
            .filter_map(|key| value(os_release, key))
            .flat_map(str::split_whitespace);
        for id in ids {
            match id {
                "fedora" if ostree => return Self::FedoraAtomic,
                "fedora" => return Self::Fedora,
                "debian" | "ubuntu" => return Self::Debian,
                "arch" => return Self::Arch,
                _ => {}
            }
        }
        Self::Other
    }

    /// The name QML uses.
    pub fn name(self) -> &'static str {
        match self {
            Self::FedoraAtomic => "fedora-atomic",
            Self::Fedora => "fedora",
            Self::Debian => "debian",
            Self::Arch => "arch",
            Self::Other => "other",
        }
    }

    /// The command that installs the plugin's package, once Proton's
    /// repository is set up where the distribution needs it.
    pub fn stealth_install_command(self) -> &'static str {
        match self {
            Self::FedoraAtomic => "rpm-ostree install python3-proton-vpn-api-core",
            Self::Fedora => "sudo dnf install python3-proton-vpn-api-core",
            Self::Debian => "sudo apt install python3-proton-vpn-api-core",
            Self::Arch => "sudo pacman -S python-proton-vpn-api-core",
            Self::Other => "",
        }
    }

    /// Proton's installation guide for the distribution.
    pub fn proton_guide_url(self) -> &'static str {
        match self {
            Self::FedoraAtomic | Self::Fedora => {
                "https://protonvpn.com/support/official-linux-vpn-fedora"
            }
            Self::Debian => "https://protonvpn.com/support/official-linux-vpn-debian",
            Self::Arch => "https://protonvpn.com/support/official-linux-vpn-arch",
            Self::Other => "https://protonvpn.com/support/linux-vpn-setup",
        }
    }
}

fn value<'a>(content: &'a str, key: &str) -> Option<&'a str> {
    content.lines().find_map(|line| {
        let (k, v) = line.trim().split_once('=')?;
        if k.trim() != key {
            return None;
        }
        let v = v.trim();
        Some(
            v.strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .or_else(|| v.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
                .unwrap_or(v),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::Family;

    #[test]
    fn families_from_os_release() {
        let cases = [
            ("ID=fedora\nVERSION_ID=45\n", false, Family::Fedora),
            (
                "ID=fedora\nVARIANT_ID=kinoite\n",
                true,
                Family::FedoraAtomic,
            ),
            (
                "ID=exampleos\nID_LIKE=\"fedora\"\nVARIANT_ID=exampleos-kde\n",
                true,
                Family::FedoraAtomic,
            ),
            (
                "ID=nobara\nID_LIKE=\"rhel centos fedora\"\n",
                false,
                Family::Fedora,
            ),
            ("ID=debian\nVERSION_ID=\"12\"\n", false, Family::Debian),
            ("ID=ubuntu\nID_LIKE=debian\n", false, Family::Debian),
            (
                "ID=linuxmint\nID_LIKE=\"ubuntu debian\"\n",
                false,
                Family::Debian,
            ),
            ("ID=arch\n", false, Family::Arch),
            ("ID=endeavouros\nID_LIKE=arch\n", false, Family::Arch),
            (
                "ID=opensuse-tumbleweed\nID_LIKE=\"opensuse suse\"\n",
                false,
                Family::Other,
            ),
            ("", false, Family::Other),
        ];
        for (content, ostree, family) in cases {
            assert_eq!(Family::detect(content, ostree), family, "{content:?}");
        }
    }

    #[test]
    fn every_family_but_other_has_a_command() {
        for family in [
            Family::FedoraAtomic,
            Family::Fedora,
            Family::Debian,
            Family::Arch,
        ] {
            assert!(
                family
                    .stealth_install_command()
                    .contains("proton-vpn-api-core")
            );
        }
        assert_eq!(Family::Other.stealth_install_command(), "");
    }
}
