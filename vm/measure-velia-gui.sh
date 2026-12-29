#!/usr/bin/env bash
# Measure the PSS of the velia GUI in the test VM, with the method of
# measure-official.sh: start in the graphical session, wait, pss.sh on the main PID, stop.
# Three runs in a row, then the median. Builds velia with tools/build-env.sh and installs it in
# ~/.local/bin. The page is the login page, outside the account, the same as in
# measure-official.sh: log out first (velia-cli logout) if the VM is signed in.
# The PSS is informative: it has no limit and no OK/OVER (the user's decision of 2026-11-13).
# Usage: measure-velia-gui.sh [wait_seconds]   (default 10)
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
root="$(dirname "$here")"
wait_s=${1:-10}
# shellcheck source=lib-gui-measure.sh
. "$here/lib-gui-measure.sh"

cd "$root"
tools/build-env.sh cargo build --release -p velia
"$here/copy.sh" "$root/target/release/velia" ".local/bin/velia"

out="$(mktemp)"
trap 'rm -f "$out"' EXIT
measure_gui velia velia-gui '/home/velia/.local/bin/velia' 3 "$wait_s" | tee "$out"
median=$(sed -n 's/.*pss_kb=\([0-9]*\).*/\1/p' "$out" | sort -n | sed -n 2p)
[ -n "$median" ] || { echo "no PSS value read" >&2; exit 1; }
echo "velia (GUI) median over 3 runs: pss_kb=$median (informative: no limit, next to the official app)"
