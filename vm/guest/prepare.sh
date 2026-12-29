#!/usr/bin/env bash
# Install what the tests need in the VM. Idempotent. Runs inside the VM.
set -euo pipefail

if [ ! -f /var/lib/velia-provisioned ] || [ "${VELIA_TEST_VM:-}" != 1 ]; then
    echo "refusing to run: this is not the test VM (needs /var/lib/velia-provisioned and VELIA_TEST_VM=1)" >&2
    exit 1
fi

pkgs=(wireguard-tools jq libsecret iproute gnome-keyring tcpdump bpftool dnsmasq nftables curl bind-utils)
missing=()
for p in "${pkgs[@]}"; do
    rpm -q "$p" >/dev/null 2>&1 || missing+=("$p")
done
if [ "${#missing[@]}" -gt 0 ]; then
    sudo dnf -y install "${missing[@]}"
fi

# A second user that never logs in: the "other user" of the polkit and owner checks.
if ! id intruder >/dev/null 2>&1; then
    sudo useradd --create-home --comment "Velia test, another user without a session" intruder
fi

fixture="$(dirname "$0")/secret-service-fixture.sh"
if [ -x "$fixture" ]; then
    "$fixture"
fi
plugin="$(dirname "$0")/protun-plugin.sh"
if [ -x "$plugin" ]; then
    "$plugin"
fi
echo "prepare: ok"
