#!/usr/bin/env bash
# Shows the Velia window on your screen against a fake daemon, without a
# network, an account, the real daemon or KWallet.
#
# It starts a private D-Bus session bus in a temporary folder, the fake daemon
# (velia-fake-daemon) on it, and velia with that bus and temporary XDG folders.
# Only the Plasma color scheme (kdeglobals) is copied in, so the window follows
# your theme and accent. Closing the window ends everything.
#
# Usage:
#   tools/build-env.sh tools/gui-preview.sh <scenario> [--servers <n> | --world] [--gtk | --compact | --gallery]
#   scenarios: logged-out, logged-out-blocking, two-factor, disconnected,
#     disconnected-advanced, connecting, connected, connected-free,
#     connected-kill-switch, reconnecting, error-helper, notice-settings, empty
#   --servers <n>   n generated servers in each country
#   --world         a list the size of the real one: 60 countries with their cities
#   --gtk           the GNOME app (velia-gtk) in place of velia
#   --compact       the compact window
#   --gallery       every component in every state (the scenario is not used)
# In the scenario logged-out the password "good" signs in.
# The preview has no screen reader support: it runs on a private bus with no
# accessibility bus, so Orca does not see the window. Check Orca in the VM.
set -euo pipefail

cd "$(dirname "$0")/.."
if [ "$#" -lt 1 ]; then
    sed -n '2,/^set /{/^set /!p}' "$0" >&2
    exit 2
fi
scenario="$1"
shift
servers=() mode=() app=velia
while [ "$#" -gt 0 ]; do
    case "$1" in
        --servers)
            [ "$#" -ge 2 ] && [[ "$2" =~ ^[0-9]+$ ]] || { echo "--servers needs a number" >&2; exit 2; }
            servers=(--servers "$2")
            shift 2
            ;;
        --world)
            servers=(--world)
            shift
            ;;
        --gtk)
            app=velia-gtk
            shift
            ;;
        --compact | --gallery)
            mode=("$1")
            shift
            ;;
        *)
            echo "unknown option $1" >&2
            exit 2
            ;;
    esac
done

cargo build -q -p "$app" -p velia-testkit
target="${CARGO_TARGET_DIR:-$PWD/target}/debug"

work="$(mktemp -d)"
chmod 700 "$work"
mkdir "$work/bus" "$work/config" "$work/data" "$work/state" "$work/cache"
daemon_pid= bus_pid=
cleanup() {
    [ -n "$daemon_pid" ] && kill "$daemon_pid" 2>/dev/null || true
    [ -n "$bus_pid" ] && kill "$bus_pid" 2>/dev/null || true
    rm -rf "$work"
}
trap cleanup EXIT INT TERM

# The theme: the color scheme and accent of Plasma, as a copy.
for file in kdeglobals kdedefaults; do
    [ -e "${XDG_CONFIG_HOME:-$HOME/.config}/$file" ] && cp -r "${XDG_CONFIG_HOME:-$HOME/.config}/$file" "$work/config/"
done
# The icon theme kdeglobals names may live in the user's data folder, which the
# private XDG_DATA_HOME hides: link it in.
[ -d "${XDG_DATA_HOME:-$HOME/.local/share}/icons" ] && ln -s "${XDG_DATA_HOME:-$HOME/.local/share}/icons" "$work/data/icons"

# A bus that starts nothing by itself: no service directory.
cat >"$work/bus.conf" <<CONF
<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:dir=$work/bus</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>
CONF
started="$(dbus-daemon --fork --print-address=1 --print-pid=1 --config-file="$work/bus.conf")"
address="$(sed -n 1p <<<"$started")"
bus_pid="$(sed -n 2p <<<"$started")"
[ -n "$address" ] && [ -n "$bus_pid" ] || { echo "the private bus did not start" >&2; exit 1; }

export DBUS_SESSION_BUS_ADDRESS="$address"
export VELIA_PRIVATE_BUS_DIR="$work/bus"
export XDG_CONFIG_HOME="$work/config" XDG_DATA_HOME="$work/data" XDG_STATE_HOME="$work/state" XDG_CACHE_HOME="$work/cache"

"$target/velia-fake-daemon" --scenario "$scenario" "${servers[@]}" &
daemon_pid=$!
sleep 1
kill -0 "$daemon_pid" 2>/dev/null || { echo "the fake daemon did not start" >&2; exit 1; }

echo "Preview of the scenario $scenario on a private bus. Close the window to end."
"$target/$app" "${mode[@]}"
