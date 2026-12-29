#!/usr/bin/env bash
# The features gate, from the host: creates and prepares the test VM, installs Velia with the
# test transport, brings up the WireGuard peer and the fake agent, runs the 26 checks and takes the peer down.
# The last line is "GATE PASS (<n> checks)" or "GATE FAIL (<k> of <n>)", with the same exit code.
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
total_checks=26
vm_run() { "$here/run.sh" --env VELIA_TEST_VM=1 "$@"; }

# A setup step that fails stops the gate before any check ran: none of the checks passed.
step() { "$@" >&2 || { echo "gate setup failed at: $*" >&2; echo "GATE FAIL ($total_checks of $total_checks)"; exit 1; }; }

step "$here/create.sh"
step vm_run "$here/guest/prepare.sh"
step "$here/install-velia.sh" --test-transport
step vm_run "$here/guest/peer.sh" up
step vm_run "$here/guest/peer.sh" agent-up

out=$(vm_run "$here/guest/gate-features.sh")
rc=$?
vm_run "$here/guest/peer.sh" agent-down >&2 || true
vm_run "$here/guest/peer.sh" down >&2 || true

printf '%s\n' "$out"
total=$(grep -c '^\(PASS\|FAIL\) ' <<<"$out")
failed=$(grep -c '^FAIL ' <<<"$out")
if [ "$rc" -eq 0 ] && [ "$failed" -eq 0 ] && [ "$total" -eq "$total_checks" ]; then
    echo "GATE PASS ($total checks)"
    exit 0
fi
# Checks that never ran count as failed.
failed=$((failed + total_checks - total))
[ "$failed" -gt 0 ] || failed=$total_checks
echo "GATE FAIL ($failed of $total_checks)"
exit 1
