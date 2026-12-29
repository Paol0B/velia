#!/usr/bin/env bash
# velia-cli with a route guard on the commands that open a tunnel (connect, reconnect, change-server):
# the packets of the tunnel go to the peer's endpoints (198.18.77.2, 198.18.77.6), which must be reached
# through a test link (route-guard-lib.sh: endpoint_guard), never through passt. Otherwise nothing is sent:
# exit 97 (the refusal is also written to the file that fails the gate check).
# $CLI of every gate and measure script (fake-env.sh). Runs inside the VM.
set -u
if [ ! -f /var/lib/velia-provisioned ] || [ "${VELIA_TEST_VM:-}" != 1 ]; then
    echo "refusing to run: this is not the test VM (needs /var/lib/velia-provisioned and VELIA_TEST_VM=1)" >&2
    exit 1
fi
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=route-guard-lib.sh
. "$here/route-guard-lib.sh"
cli_guard_main "$@"
