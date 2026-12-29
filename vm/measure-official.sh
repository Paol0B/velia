#!/usr/bin/env bash
# Measure the PSS of Proton's official Linux app in the test VM, at the login screen.
# Method: start, wait, pss.sh on the main PID, stop. The app is started
# in the graphical session of user velia with systemd-run --user. Do not log in: the page is
# the login page, the same page that measure-velia-gui.sh measures for velia.
# One run; measure-velia-gui.sh takes the median of three, to compare with this value.
# Usage: measure-official.sh [wait_seconds]   (default 10)
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
root="$(dirname "$here")"
wait_s=${1:-10}
# shellcheck source=lib-gui-measure.sh
. "$here/lib-gui-measure.sh"

# Proton's background service (split tunneling daemon, runs as root: smaps needs sudo).
service='dpid=$(pgrep -f "python3 -m proton.vpn.daemon" | head -1 || true)
if [ -n "$dpid" ]; then
    echo "service (proton.vpn.daemon, root): $(sudo /tmp/pss.sh "$dpid")"
else
    echo "service (proton.vpn.daemon): not running"
fi'

measure_gui "app (protonvpn-app, GUI)" velia-official-app protonvpn-app 1 "$wait_s" "$service"
