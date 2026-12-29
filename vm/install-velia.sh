#!/usr/bin/env bash
# Build velia-daemon, velia-cli and velia-helper with tools/build-env.sh and install them in the test VM.
# velia-helper goes to the system paths, through vm/guest/install-helper.sh.
# Usage: install-velia.sh [--test-transport]
#   --test-transport  also builds velia-fake-proton, velia-fake-agent, velia-world-echo and a daemon that honours VELIA_API_URL.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
root="$(dirname "$here")"
cd "$root"

args=(-p velia-daemon -p velia-cli)
bins=(velia-daemon velia-cli)
case "${1:-}" in
    "") ;;
    --test-transport)
        # "velia-daemon/insecure-test-transport" does not work since velia-daemon has a dev-dependency
        # on itself: cargo then reads it as the feature of that dependency and builds the
        # daemon without the test transport. The plain name reaches the daemon only.
        args+=(-p velia-testkit --features insecure-test-transport)
        bins+=(velia-fake-proton velia-fake-agent velia-world-echo)
        ;;
    *)
        echo "usage: $0 [--test-transport]" >&2
        exit 2
        ;;
esac

tools/build-env.sh cargo build --release "${args[@]}"
# On its own and with its binary only: the feature test-support (the fakes) must stay off.
tools/build-env.sh cargo build --release -p velia-helper --bin velia-helper

for b in "${bins[@]}"; do
    "$here/copy.sh" "$root/target/release/$b" ".local/bin/$b"
done
"$here/copy.sh" "$root/tools/measure/pss.sh" ".local/bin/pss.sh"
"$here/copy.sh" "$root/crates/velia-captcha/qml/captcha.qml" ".local/share/velia/captcha.qml"

# @bindir@ is %h/.local/bin in the unit and the absolute path in the D-Bus file.
unit_tmp=$(mktemp)
dbus_tmp=$(mktemp)
trap 'rm -f "$unit_tmp" "$dbus_tmp"' EXIT
sed 's|@bindir@|%h/.local/bin|g' "$root/crates/velia-daemon/data/velia-daemon.service" >"$unit_tmp"
sed 's|@bindir@|/home/velia/.local/bin|g' "$root/crates/velia-daemon/data/io.github.paol0b.Velia.Daemon1.service" >"$dbus_tmp"
"$here/copy.sh" "$unit_tmp" ".config/systemd/user/velia-daemon.service"
"$here/copy.sh" "$dbus_tmp" ".local/share/dbus-1/services/io.github.paol0b.Velia.Daemon1.service"

"$here/ssh.sh" 'systemctl --user daemon-reload && busctl --user call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus ReloadConfig'

staging=velia-run/helper-staging
"$here/copy.sh" "$root/target/release/velia-helper" "$staging/velia-helper"
for f in velia-helper.service velia-helper-boot.service run-velia-bpf.mount io.github.paol0b.Velia.Helper1.conf \
    io.github.paol0b.Velia.Helper1.service io.github.paol0b.Velia.policy velia-helper.sysusers; do
    "$here/copy.sh" "$root/crates/velia-helper/data/$f" "$staging/$f"
done
"$here/run.sh" --env VELIA_TEST_VM=1 "$here/guest/install-helper.sh" /home/velia/$staging

# The app: next to velia-daemon, which starts it from the tray icon. Its desktop file and icons
# go to the user's data folder.
tools/build-env.sh cargo build --release -p velia
"$here/copy.sh" "$root/target/release/velia" ".local/bin/velia"
"$here/copy.sh" "$root/crates/velia/data/io.github.paol0b.Velia.desktop" ".local/share/applications/io.github.paol0b.Velia.desktop"
app_icons="crates/velia/data/icons/hicolor/scalable"
for icon in "$root/$app_icons"/*/*.svg; do
    "$here/copy.sh" "$icon" ".local/share/icons/hicolor/scalable/$(basename "$(dirname "$icon")")/$(basename "$icon")"
done
echo "install-velia: ok"
