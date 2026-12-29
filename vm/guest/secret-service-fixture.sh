#!/usr/bin/env bash
# Give the test VM a Secret Service that needs no prompt. Idempotent. Runs inside the VM, as velia.
#
# Plasma 6 runs ksecretd on org.freedesktop.secrets, and it asks for a password in a window.
# This turns KWallet off, takes the bus name away from it and serves it with
# gnome-keyring, unlocked with an empty password, from a user unit that D-Bus activates.
set -euo pipefail

if [ ! -f /var/lib/velia-provisioned ] || [ "${VELIA_TEST_VM:-}" != 1 ]; then
    echo "refusing to run: this is not the test VM (needs /var/lib/velia-provisioned and VELIA_TEST_VM=1)" >&2
    exit 1
fi

unit=velia-test-keyring.service
unit_dir="$HOME/.config/systemd/user"
dbus_dir="$HOME/.local/share/dbus-1/services"

kwriteconfig6 --file kwalletrc --group Wallet --key Enabled false

mkdir -p "$unit_dir" "$dbus_dir"

cat >"$unit_dir/$unit" <<'UNIT'
[Unit]
Description=Velia test keyring (Secret Service without prompts)

[Service]
Type=dbus
BusName=org.freedesktop.secrets
# One empty line on stdin: the empty password that unlocks the login keyring.
StandardInput=data
StandardInputData=Cg==
ExecStart=/usr/bin/gnome-keyring-daemon --foreground --replace --components=secrets --unlock
UNIT

cat >"$dbus_dir/org.freedesktop.secrets.service" <<SERVICE
[D-BUS Service]
Name=org.freedesktop.secrets
Exec=/usr/bin/systemctl --user start $unit
SystemdService=$unit
SERVICE

systemctl --user daemon-reload
busctl --user call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus ReloadConfig

if ! systemctl --user is-active --quiet "$unit"; then
    # ksecretd and kwalletd6 hold the name; they are D-Bus activated and no longer
    # started once the override service file above is loaded.
    pkill -x ksecretd || true
    pkill -x kwalletd6 || true
    for _ in $(seq 1 20); do
        busctl --user status org.freedesktop.secrets >/dev/null 2>&1 || break
        sleep 0.5
    done
    systemctl --user start "$unit"
fi

for _ in $(seq 1 20); do
    systemctl --user is-active --quiet "$unit" && break
    sleep 0.5
done
systemctl --user is-active "$unit"
