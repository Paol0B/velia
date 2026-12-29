#!/usr/bin/env bash
# Install Proton's `protun` NetworkManager plugin in the test VM, so that Stealth profiles
# can be tried. Idempotent. Runs inside the VM, never on the host.
# Usage: protun-plugin.sh
set -euo pipefail

if [ ! -f /var/lib/velia-provisioned ] || [ "${VELIA_TEST_VM:-}" != 1 ]; then
    echo "refusing to run: this is not the test VM (needs /var/lib/velia-provisioned and VELIA_TEST_VM=1)" >&2
    exit 1
fi

repo=/etc/yum.repos.d/protonvpn-stable.repo

# Every gpgcheck line of the repository file must be 1, and there must be one.
check_repo() {
    if ! grep -Eq '^gpgcheck[[:space:]]*=' "$repo" \
        || grep -E '^gpgcheck[[:space:]]*=' "$repo" | grep -Evq '^gpgcheck[[:space:]]*=[[:space:]]*1[[:space:]]*$'; then
        echo "protun-plugin: $repo does not have gpgcheck=1 on every repository, refusing to use it" >&2
        exit 1
    fi
    echo "protun-plugin: $repo has gpgcheck=1"
}

if [ -x /usr/libexec/nm-protun-service ]; then
    [ ! -f "$repo" ] || check_repo
    echo "protun-plugin: already installed"
    exit 0
fi

# Proton publishes the release package under its version only, so the version is pinned here.
# The RPM holds just the repository file; it is not signature-checked (the key is in the repo it
# adds), so the file is checked below before anything is installed from the repository.
release=https://repo.protonvpn.com/fedora-45-stable/protonvpn-stable-release/protonvpn-stable-release-1.0.5-1.noarch.rpm
if ! rpm -q protonvpn-stable-release >/dev/null 2>&1; then
    sudo dnf -y install "$release"
fi
[ -f "$repo" ] || { echo "protun-plugin: $repo is missing" >&2; exit 1; }
check_repo
sudo dnf -y install python3-proton-vpn-api-core

[ -x /usr/libexec/nm-protun-service ] || { echo "protun-plugin: nm-protun-service is still missing" >&2; exit 1; }
echo "protun-plugin: ok"
