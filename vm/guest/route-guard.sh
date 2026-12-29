#!/usr/bin/env bash
# Route guard for every probe that leaves a process of the VM: no packet may reach the host's network
# (passt, enp1s0). Runs inside the VM, as any user.
# Usage: route-guard.sh ADDRESS [COMMAND [ARG...]]
#   Both routes to ADDRESS, plain and with the split tunneling mark (0x56454c41), must go through velia0
#   or a link of the test namespaces (vworld-host, vpeer-host) or lo (route-guard-lib.sh). Then it runs
#   COMMAND (exec) and exits with its status. Otherwise it sends nothing, appends a line to
#   $XDG_RUNTIME_DIR/velia-gate-refused (the gate turns that into a FAIL) and exits 97.
#   Addresses inside the tunnel (10.2.0.1, 2a07:b944::2:1) are not tested with this script: they are
#   pinged with `ping -I velia0`, bound to the device, which cannot leave through another link.
set -u
if [ ! -f /var/lib/velia-provisioned ] || [ "${VELIA_TEST_VM:-}" != 1 ]; then
    echo "refusing to run: this is not the test VM (needs /var/lib/velia-provisioned and VELIA_TEST_VM=1)" >&2
    exit 1
fi
[ "$#" -ge 1 ] || { echo "usage: $0 ADDRESS [COMMAND [ARG...]]" >&2; exit 2; }
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=route-guard-lib.sh
. "$here/route-guard-lib.sh"
addr=$1
shift
refused="${XDG_RUNTIME_DIR:-/tmp}/velia-gate-refused"
if ! route_safe "$addr"; then
    echo "$route_refusal: nothing sent" >>"$refused"
    echo "route-guard: $route_refusal: nothing sent" >&2
    exit 97
fi
[ "$#" -gt 0 ] || exit 0
exec "$@"
