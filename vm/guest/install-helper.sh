#!/usr/bin/env bash
# Install velia-helper in the test VM, in the system paths of a package. Runs inside the VM, as root (it
# re-runs itself with sudo). Never outside the test VM.
# Usage: install-helper.sh STAGING_DIR
#   STAGING_DIR holds velia-helper (built with `cargo build --release -p velia-helper --bin velia-helper`)
#   and the files of crates/velia-helper/data/. vm/install-velia.sh fills it and calls this script.
# Installs: /usr/libexec/velia-helper, the units velia-helper.service, velia-helper-boot.service
# (enabled) and run-velia-bpf.mount (started), the bus policy and activation file, the polkit
# actions and the system user; then reloads systemd and the system bus. A running service is
# stopped, so the next call starts the new binary.
set -euo pipefail

if [ ! -f /var/lib/velia-provisioned ] || [ "${VELIA_TEST_VM:-}" != 1 ]; then
    echo "refusing to run: this is not the test VM (needs /var/lib/velia-provisioned and VELIA_TEST_VM=1)" >&2
    exit 1
fi

if [ "$(id -u)" -ne 0 ]; then
    exec sudo VELIA_TEST_VM=1 "$0" "$@"
fi

if [ "$#" -ne 1 ] || [ ! -d "$1" ]; then
    echo "usage: $0 STAGING_DIR" >&2
    exit 2
fi
src=$1
for f in velia-helper velia-helper.service velia-helper-boot.service run-velia-bpf.mount \
    io.github.paol0b.Velia.Helper1.conf io.github.paol0b.Velia.Helper1.service io.github.paol0b.Velia.policy \
    velia-helper.sysusers; do
    [ -f "$src/$f" ] || { echo "missing $src/$f" >&2; exit 1; }
done

# The installed binary must not carry the test fakes (feature test-support).
for fake in FakeAuthority FakeCallers RecordingKernel MemoryStore; do
    if grep -a -q "$fake" "$src/velia-helper"; then
        echo "refusing to install: velia-helper contains $fake (built with test-support)" >&2
        exit 1
    fi
done

libexecdir=/usr/libexec
units=/usr/lib/systemd/system
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for unit in velia-helper.service velia-helper-boot.service; do
    sed "s|@libexecdir@|$libexecdir|g" "$src/$unit" >"$tmp/$unit"
done

systemctl stop velia-helper.service 2>/dev/null || true
systemctl unmask --runtime velia-helper.service 2>/dev/null || true
# The lock directory of an earlier install (mode 0755, with a lock file): made again 0700 at the
# next start.
rm -rf /run/velia-helper

install -D -m 0755 -o root -g root "$src/velia-helper" "$libexecdir/velia-helper"
install -D -m 0644 -o root -g root "$tmp/velia-helper.service" "$units/velia-helper.service"
install -D -m 0644 -o root -g root "$tmp/velia-helper-boot.service" "$units/velia-helper-boot.service"
install -D -m 0644 -o root -g root "$src/run-velia-bpf.mount" "$units/run-velia-bpf.mount"
install -D -m 0644 -o root -g root "$src/io.github.paol0b.Velia.Helper1.conf" /usr/share/dbus-1/system.d/io.github.paol0b.Velia.Helper1.conf
install -D -m 0644 -o root -g root "$src/io.github.paol0b.Velia.Helper1.service" /usr/share/dbus-1/system-services/io.github.paol0b.Velia.Helper1.service
install -D -m 0644 -o root -g root "$src/io.github.paol0b.Velia.policy" /usr/share/polkit-1/actions/io.github.paol0b.Velia.policy
install -D -m 0644 -o root -g root "$src/velia-helper.sysusers" /usr/lib/sysusers.d/velia-helper.conf

systemd-sysusers /usr/lib/sysusers.d/velia-helper.conf
restorecon -R "$libexecdir/velia-helper" "$units/velia-helper.service" "$units/velia-helper-boot.service" \
    "$units/run-velia-bpf.mount" /usr/share/dbus-1/system.d/io.github.paol0b.Velia.Helper1.conf \
    /usr/share/dbus-1/system-services/io.github.paol0b.Velia.Helper1.service \
    /usr/share/polkit-1/actions/io.github.paol0b.Velia.policy /usr/lib/sysusers.d/velia-helper.conf
systemctl daemon-reload
systemctl enable velia-helper-boot.service
systemctl start run-velia-bpf.mount
busctl call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus ReloadConfig
echo "install-helper: ok ($(id -u velia-helper):$(id -g velia-helper))"
